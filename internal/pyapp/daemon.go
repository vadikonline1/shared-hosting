package pyapp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/siteusers"
)

// Daemon is the root service that keeps the Python sites running.
type Daemon struct {
	File   string // applications, written by the panel
	Status string // report for the panel
	LogDir string // <domain>.log
	Root   string // /home
	Self   string // this binary, for py-exec
	// Memory and Pids bound one site (cgroup v2; 0 = default).
	Memory int64
	Pids   int
	// command starts one application (tests replace it).
	command func(a App, home string) (*exec.Cmd, error)

	cg      *cgroups
	mu      sync.Mutex
	runners map[string]*runner
	poll    time.Duration
}

// ids resolves the user an application runs as: hp_<slug>, whose home is
// exactly <root>/<domain>.
func ids(root string, a App) (uid, gid uint32, home string, err error) {
	name := siteusers.UserName(a.Slug)
	if !siteusers.ValidUser(name) {
		return 0, 0, "", errors.New("utilizator de site invalid")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, "", fmt.Errorf("utilizatorul %s nu există", name)
	}
	home = filepath.Join(root, a.Domain)
	if filepath.Clean(u.HomeDir) != home {
		return 0, 0, "", errors.New("utilizatorul nu aparține site-ului")
	}
	ui, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gi, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || ui == 0 || gi == 0 {
		return 0, 0, "", errors.New("uid/gid invalid")
	}
	return uint32(ui), uint32(gi), home, nil
}

func (d *Daemon) execAs(a App, _ string) (*exec.Cmd, error) {
	uid, gid, home, err := ids(d.Root, a)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(request{App: a, Home: home})
	cmd := exec.Command(d.Self, "py-exec")
	cmd.Stdin = bytes.NewReader(b)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	return cmd, nil
}

// Run follows the applications file until ctx ends, then stops everything.
func (d *Daemon) Run(ctx context.Context) {
	if d.command == nil {
		d.command = d.execAs
	}
	if d.poll == 0 {
		d.poll = 500 * time.Millisecond
	}
	if d.Memory == 0 {
		d.Memory = 1 << 30
	}
	if d.Pids == 0 {
		d.Pids = 512
	}
	d.runners = map[string]*runner{}
	d.cg = newCgroups()
	if d.cg == nil {
		log.Print("python: fără cgroup v2, limitele de memorie per site nu se aplică")
	}
	d.report()
	var last os.FileInfo
	for {
		if fi, err := os.Lstat(d.File); err == nil && (last == nil || !os.SameFile(fi, last) || !fi.ModTime().Equal(last.ModTime()) || fi.Size() != last.Size()) {
			if apps, err := load(d.File); err != nil {
				log.Printf("python: %v", err)
			} else {
				d.reconcile(ctx, apps)
			}
			last = fi
		}
		select {
		case <-ctx.Done():
			d.mu.Lock()
			rs := make([]*runner, 0, len(d.runners))
			for _, r := range d.runners {
				rs = append(rs, r)
			}
			d.mu.Unlock()
			for _, r := range rs {
				<-r.done
			}
			return
		case <-time.After(d.poll):
		}
	}
}

func (d *Daemon) reconcile(ctx context.Context, apps []App) {
	want := map[string]App{}
	ports := map[int]string{}
	for _, a := range apps {
		if err := a.Validate(); err != nil {
			log.Printf("python: %q: %v", a.Domain, err)
			continue
		}
		if o, dup := ports[a.Port]; dup {
			log.Printf("python: %s: portul %d e al site-ului %s", a.Domain, a.Port, o)
			continue
		}
		ports[a.Port], want[a.Domain] = a.Domain, a
	}
	d.mu.Lock()
	gone := map[string]*runner{}
	for dom, r := range d.runners {
		// Another port or user is another application.
		if a, ok := want[dom]; !ok || a.Port != r.port || a.Slug != r.slug {
			gone[dom] = r
		}
	}
	d.mu.Unlock()
	// All at once: each may take a few seconds to end.
	for _, r := range gone {
		r.cancel()
	}
	for dom, r := range gone {
		<-r.done
		d.mu.Lock()
		delete(d.runners, dom)
		d.mu.Unlock()
		if _, ok := want[dom]; !ok {
			_ = os.Remove(LogPath(d.LogDir, dom))
			_ = os.Remove(LogPath(d.LogDir, dom) + ".1")
		}
	}
	for dom, a := range want {
		d.mu.Lock()
		r := d.runners[dom]
		if r == nil {
			rctx, cancel := context.WithCancel(ctx)
			r = &runner{d: d, port: a.Port, slug: a.Slug, app: a, cancel: cancel, done: make(chan struct{}), changed: make(chan struct{}, 1)}
			r.status = Status{Domain: dom, State: StateStarting, Since: time.Now()}
			d.runners[dom] = r
			d.mu.Unlock()
			go r.loop(rctx)
			continue
		}
		d.mu.Unlock()
		r.update(a)
	}
	d.report()
}

// report writes the status file.
func (d *Daemon) report() {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := []Status{}
	for _, r := range d.runners {
		r.mu.Lock()
		l = append(l, r.status)
		r.mu.Unlock()
	}
	slices.SortFunc(l, func(a, b Status) int { return strings.Compare(a.Domain, b.Domain) })
	b, _ := json.Marshal(l)
	if err := writeFile(d.Status, b, 0o640); err != nil {
		log.Printf("python: stare: %v", err)
	}
}

// runner keeps one application alive.
type runner struct {
	d       *Daemon
	port    int
	slug    string
	cancel  context.CancelFunc
	done    chan struct{}
	changed chan struct{}

	mu     sync.Mutex
	app    App
	status Status

	hold *net.TCPListener // the site's port, while the daemon owns it
	page *http.Server     // answers visitors while the application is down
}

func (r *runner) update(a App) {
	r.mu.Lock()
	same := reflect.DeepEqual(r.app, a)
	r.app = a
	r.mu.Unlock()
	if !same {
		select {
		case r.changed <- struct{}{}:
		default:
		}
	}
}

func (r *runner) current() App {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.app
}

func (r *runner) set(state, msg string) {
	r.mu.Lock()
	diff := r.status.State != state || r.status.Message != msg
	if diff {
		r.status.State, r.status.Message, r.status.Since = state, msg, time.Now()
	}
	r.mu.Unlock()
	if diff {
		r.d.report()
	}
}

var errSetup = errors.New("instalare eșuată")

const (
	stableAfter = time.Minute // an application up this long starts over with short pauses
	maxPause    = time.Minute
	stopWait    = 10 * time.Second
)

func (r *runner) loop(ctx context.Context) {
	defer close(r.done)
	defer r.release()
	pause := time.Second
	for ctx.Err() == nil {
		// Drop a pending change: current() below already includes it.
		select {
		case <-r.changed:
		default:
		}
		a := r.current()
		r.serveDown()
		if a.Stopped {
			r.set(StateStopped, "")
			r.wait(ctx, 0)
			continue
		}
		start := time.Now()
		err := r.runOnce(ctx, a)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil: // settings changed
			pause = time.Second
			continue
		case errors.Is(err, errSetup):
			// Trying again without a change would only fail again.
			r.serveDown()
			r.wait(ctx, 0)
			pause = time.Second
			continue
		}
		if time.Since(start) > stableAfter {
			pause = time.Second
		}
		r.logf("aplicația s-a oprit (%v), o pornesc din nou în %s", err, pause)
		r.set(StateFailed, "aplicația s-a oprit: "+err.Error()+" (vezi jurnalul)")
		r.serveDown()
		if r.wait(ctx, pause) {
			pause = time.Second
		} else {
			pause = min(pause*2, maxPause)
		}
	}
}

// wait blocks until a change (true), the end, or d (0 = no limit).
func (r *runner) wait(ctx context.Context, d time.Duration) bool {
	var t <-chan time.Time
	if d > 0 {
		t = time.After(d)
	}
	select {
	case <-ctx.Done():
	case <-t:
	case <-r.changed:
		return true
	}
	return false
}

// listen takes the site's port (kept while the daemon runs, except for
// applications that bind it themselves).
func (r *runner) listen() error {
	if r.hold != nil {
		return nil
	}
	l, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(r.port))
	if err != nil {
		return err
	}
	r.hold = l.(*net.TCPListener)
	return nil
}

func (r *runner) release() {
	r.stopPage()
	if r.hold != nil {
		r.hold.Close()
		r.hold = nil
	}
}

func (r *runner) stopPage() {
	if r.page != nil {
		r.page.Close()
		r.page = nil
	}
}

// serveDown answers with a short 503 page while the application is not
// running, so visitors do not wait on a silent port.
func (r *runner) serveDown() {
	if r.page != nil {
		return
	}
	if err := r.listen(); err != nil {
		log.Printf("python: %s: %v", r.current().Domain, err)
		return
	}
	f, err := r.hold.File()
	if err != nil {
		return
	}
	l, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return
	}
	r.page = &http.Server{ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "10")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, downPage)
		})}
	go func(s *http.Server) { _ = s.Serve(l) }(r.page)
}

const downPage = `<!doctype html>
<html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Site indisponibil momentan</title></head>
<body><h1>Site indisponibil momentan</h1><p>Aplicația pornește sau este oprită. Reveniți în câteva momente.</p></body></html>
`

// runOnce runs the application until it ends (an error) or its settings
// change (nil).
func (r *runner) runOnce(ctx context.Context, a App) error {
	r.set(StateStarting, "")
	if err := r.listen(); err != nil {
		return fmt.Errorf("portul %d nu e liber", r.port)
	}
	cmd, err := r.d.command(a, filepath.Join(r.d.Root, a.Domain))
	if err != nil {
		return err
	}
	sock, err := r.hold.File()
	if err != nil {
		return err
	}
	defer sock.Close()
	if a.Mode == ModeCommand {
		sock.Close()
		if sock, err = os.Open(os.DevNull); err != nil {
			return err
		}
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	_ = syscall.SetNonblock(pair[0], true)
	ctl, theirs := os.NewFile(uintptr(pair[0]), "control"), os.NewFile(uintptr(pair[1]), "control-child")
	defer ctl.Close()
	out, err := openLog(LogPath(r.d.LogDir, a.Domain))
	if err != nil {
		theirs.Close()
		return err
	}
	defer out.Close()
	pr, pw, err := os.Pipe()
	if err != nil {
		theirs.Close()
		return err
	}
	cmd.ExtraFiles = []*os.File{sock, theirs}
	cmd.Stdout, cmd.Stderr = pw, pw
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cg := r.d.cg.open(siteusers.UserName(a.Slug), r.d.Memory, r.d.Pids)
	defer cg.close()
	cg.attach(cmd.SysProcAttr)
	// Passing the socket to a child makes it blocking for everyone who
	// shares it, and a server waiting in a blocking accept can't be closed.
	// So the 503 page pauses here; visitors wait a few milliseconds.
	r.stopPage()
	err = cmd.Start()
	theirs.Close()
	pw.Close()
	r.serveDown()
	if err != nil {
		pr.Close()
		return err
	}
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(out, pr) // ends when the last process closes it
		pr.Close()
	}()
	defer func() {
		select {
		case <-copied:
		case <-time.After(time.Second):
		}
	}()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	stop := func(grace time.Duration) {
		pgid := cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(grace):
		}
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		cg.kill()
	}
	msgs := make(chan string)
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		defer close(msgs)
		sc := bufio.NewScanner(ctl)
		for sc.Scan() {
			select {
			case msgs <- sc.Text():
			case <-quit:
				return
			}
		}
	}()
	var up <-chan time.Time
	setupErr := ""
	for {
		select {
		case <-ctx.Done():
			stop(stopWait)
			return ctx.Err()
		case <-r.changed:
			stop(stopWait)
			return nil
		case m, ok := <-msgs:
			switch {
			case !ok:
				msgs = nil
			case m == msgInstall:
				r.set(StateInstalling, "")
			case m == msgStart:
				r.set(StateStarting, "")
				r.stopPage()
				if a.Mode == ModeCommand {
					r.release()
				}
				_, _ = io.WriteString(ctl, "ok\n")
				up = time.After(3 * time.Second)
			case strings.HasPrefix(m, msgError):
				setupErr = oneLine(strings.TrimPrefix(m, msgError))
			}
		case <-up:
			up = nil
			r.set(StateRunning, "")
		case err := <-exited:
			// Workers left behind would keep the socket.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			cg.kill()
			if msgs != nil && setupErr == "" {
				// The reason may still be on its way.
				t := time.After(time.Second)
				for m := ""; msgs != nil; {
					select {
					case m2, ok := <-msgs:
						if m = m2; !ok {
							msgs = nil
						} else if strings.HasPrefix(m, msgError) {
							setupErr = oneLine(strings.TrimPrefix(m, msgError))
						}
					case <-t:
						msgs = nil
					}
				}
			}
			if setupErr != "" {
				r.set(StateFailed, setupErr)
				return errSetup
			}
			if err == nil {
				err = errors.New("cod 0")
			}
			return err
		}
	}
}

func (r *runner) logf(format string, args ...any) {
	f, err := openLog(LogPath(r.d.LogDir, r.current().Domain))
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "hpanel: [%s] %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

// logFile is a log with one older copy (<name>.1).
type logFile struct {
	mu   sync.Mutex
	path string
	f    *os.File
	n    int64
}

const maxLog = 5 << 20

func openLog(p string) (*logFile, error) {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	l := &logFile{path: p, f: f}
	if fi, err := f.Stat(); err == nil {
		l.n = fi.Size()
	}
	return l, nil
}

func (l *logFile) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return len(b), nil // the application ended; drop what is left
	}
	if l.n > maxLog {
		if os.Rename(l.path, l.path+".1") == nil {
			if f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640); err == nil {
				l.f.Close()
				l.f, l.n = f, 0
			}
		}
	}
	n, err := l.f.Write(b)
	l.n += int64(n)
	if err != nil {
		return len(b), nil // a full disk must not block the application
	}
	return n, nil
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
