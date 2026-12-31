package term

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/vadikonline1/shared-hosting/internal/siteusers"
)

// Daemon is the root service.
type Daemon struct {
	Socket string // e.g. /run/hpanel-term/term.sock
	Gid    int    // group allowed to connect (hpanel); -1 = unchanged
	Self   string // this binary, for term-child
	Root   string // /home
	// MaxSession bounds one session; MaxSessions the concurrent ones.
	MaxSession  time.Duration
	MaxSessions int32

	active atomic.Int32
}

// SiteUserFor resolves the site user of a request: hp_<slug>, with home
// exactly <root>/<domain>.
func SiteUserFor(root string, req Request) (*user.User, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	name := siteusers.UserName(req.Slug)
	u, err := user.Lookup(name)
	if err != nil {
		return nil, fmt.Errorf("utilizatorul %s nu există", name)
	}
	home := filepath.Join(root, req.Domain)
	if filepath.Clean(u.HomeDir) != home || u.Uid == "0" {
		return nil, errors.New("utilizatorul nu aparține site-ului")
	}
	return u, nil
}

// Serve accepts sessions until ctx ends.
func (d *Daemon) Serve(ctx context.Context) error {
	if d.MaxSession == 0 {
		d.MaxSession = 4 * time.Hour
	}
	if d.MaxSessions == 0 {
		d.MaxSessions = 32
	}
	if err := os.MkdirAll(filepath.Dir(d.Socket), 0o750); err != nil {
		return err
	}
	if d.Gid >= 0 {
		_ = os.Chown(filepath.Dir(d.Socket), 0, d.Gid)
	}
	_ = os.Remove(d.Socket)
	ln, err := net.Listen("unix", d.Socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(d.Socket, 0o660); err != nil {
		return err
	}
	if d.Gid >= 0 {
		if err := os.Chown(d.Socket, 0, d.Gid); err != nil {
			return err
		}
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go d.handle(c)
	}
}

func (d *Daemon) handle(c net.Conn) {
	defer c.Close()
	if d.active.Add(1) > d.MaxSessions {
		d.active.Add(-1)
		fmt.Fprintln(c, "prea multe sesiuni deschise")
		return
	}
	defer d.active.Add(-1)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReaderSize(c, 4096)
	line, err := r.ReadSlice('\n')
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		fmt.Fprintln(c, "cerere invalidă")
		return
	}
	u, err := SiteUserFor(d.Root, req)
	if err != nil {
		fmt.Fprintln(c, err.Error())
		return
	}
	cmd := exec.Command(d.Self, "term-child", req.Domain, u.Username, req.Script)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Dir = "/"
	size := &pty.Winsize{Cols: clamp(req.Cols, 80), Rows: clamp(req.Rows, 24)}
	f, err := pty.StartWithAttrs(cmd, size, &syscall.SysProcAttr{
		Setsid: true, Setctty: true,
		// Own mount namespace (to hide everything but the site) and PID
		// namespace (the session sees only its own processes).
		Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC,
	})
	if err != nil {
		fmt.Fprintln(c, "pornirea terminalului: "+err.Error())
		return
	}
	what := "terminal"
	if req.Script != "" {
		what = "comandă din panel"
	}
	log.Printf("%s: %s (%s) deschis", what, req.Domain, u.Username)
	if _, err := io.WriteString(c, "ok\n"); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		f.Close()
		return
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(c, f)
		close(done)
	}()
	go func() {
		for {
			typ, p, err := ReadFrame(r)
			if err != nil {
				_ = cmd.Process.Kill()
				return
			}
			switch typ {
			case FrameData:
				if _, err := f.Write(p); err != nil {
					return
				}
			case FrameResize:
				if len(p) == 4 {
					cols := uint16(p[0])<<8 | uint16(p[1])
					rows := uint16(p[2])<<8 | uint16(p[3])
					_ = pty.Setsize(f, &pty.Winsize{Cols: clamp(cols, 80), Rows: clamp(rows, 24)})
				}
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(d.MaxSession):
	}
	_ = cmd.Process.Kill() // PID 1 of the session: the whole namespace goes
	_ = cmd.Wait()
	f.Close()
	log.Printf("%s: %s închis", what, req.Domain)
}

func clamp(v, def uint16) uint16 {
	if v < 10 || v > 1000 {
		return def
	}
	return v
}

// UID/GID helpers for the child.
func ids(u *user.User) (int, int, error) {
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 {
		return 0, 0, errors.New("uid/gid invalid")
	}
	return uid, gid, nil
}
