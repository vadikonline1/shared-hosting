package shield

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// maxBehind: more unread log than this is skipped (the panel was busy or
// the server is under a flood the kernel already limits).
const maxBehind = 32 << 20

// tail follows a log file from its current end, across rotations.
func tail(ctx context.Context, path string, line func(string)) {
	var f *os.File
	var off int64
	var rest string
	first := true
	closeFile := func() {
		if f != nil {
			f.Close()
			f = nil
		}
	}
	defer closeFile()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	buf := make([]byte, 256<<10)
	read := func() {
		for {
			n, err := f.ReadAt(buf, off)
			off += int64(n)
			data := rest + string(buf[:n])
			for {
				i := strings.IndexByte(data, '\n')
				if i < 0 {
					break
				}
				safely(func() { line(data[:i]) })
				data = data[i+1:]
			}
			if len(data) > 64<<10 {
				data = "" // not a log line
			}
			rest = data
			if err != nil || ctx.Err() != nil {
				return
			}
		}
	}
	for {
		if f == nil {
			var err error
			f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err == nil {
				off, rest = 0, ""
				fi, serr := f.Stat()
				if serr != nil || !fi.Mode().IsRegular() {
					closeFile()
				} else if first {
					off = fi.Size()
				}
				first = false
			} else {
				f = nil
				if os.IsNotExist(err) {
					first = false // it will be new when it appears
				}
			}
		}
		if f != nil {
			if fi, err := f.Stat(); err == nil {
				if fi.Size() < off {
					off, rest = 0, "" // truncated
				} else if fi.Size()-off > maxBehind {
					off, rest = fi.Size(), ""
				}
			}
			read()
			// Rotated: finish the old file (just read), then the new one.
			cur, err1 := os.Lstat(path)
			old, err2 := f.Stat()
			if err2 != nil || err1 == nil && !os.SameFile(cur, old) {
				closeFile()
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// followJournal reads sshd's and Dovecot's messages as they are logged.
// _SYSTEMD_UNIT is set by journald itself, so no other process can forge
// them.
func followJournal(ctx context.Context, line func([]byte)) {
	wait := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		cmd := exec.CommandContext(ctx, "journalctl", "-f", "-n", "0", "-q", "-o", "json", "--output-fields=MESSAGE,_SYSTEMD_UNIT",
			"_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=sshd.service", "_SYSTEMD_UNIT=dovecot.service")
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			sc := bufio.NewScanner(out)
			sc.Buffer(make([]byte, 16<<10), 1<<20)
			for sc.Scan() {
				b := sc.Bytes()
				safely(func() { line(b) })
			}
			_ = cmd.Process.Kill()
			err = cmd.Wait()
		}
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			wait = time.Second
		}
		if wait == time.Second {
			log.Printf("shield: journalctl s-a oprit (%v), îl repornesc", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*4, 5*time.Minute)
	}
}

// fetchLocal asks the web server on this machine for a path of a site.
func fetchLocal(ctx context.Context, domain, path string) (int, []byte, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	var last error
	for _, scheme := range []string{"https", "http"} {
		port := map[string]string{"https": "443", "http": "80"}[scheme]
		c := &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return d.DialContext(ctx, network, "127.0.0.1:"+port)
				},
				// Loopback only; the certificate may be self-signed.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: domain},
			},
		}
		u := url.URL{Scheme: scheme, Host: domain, Path: path}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("User-Agent", "hpanel-check")
		resp, err := c.Do(req)
		if err != nil {
			last = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		return resp.StatusCode, b, err
	}
	return 0, nil, last
}

// leakLoop checks sensitive paths that a stranger received with 200: many
// applications answer any address with their first page, so the content
// decides. A real leak is reported at once.
func (e *Engine) leakLoop(ctx context.Context) {
	told := map[string]time.Time{}
	for {
		var r Request
		select {
		case <-ctx.Done():
			return
		case r = <-e.leaks:
		}
		k := r.VHost + r.Path
		if time.Since(told[k]) < 24*time.Hour {
			continue
		}
		if len(told) > 5000 {
			clear(told)
		}
		told[k] = time.Now()
		safely(func() { e.checkLeak(ctx, r) })
	}
}

func (e *Engine) checkLeak(ctx context.Context, r Request) bool {
	list, err := e.Store.Sites()
	if err != nil {
		return false
	}
	domain := ""
	for _, s := range list {
		if s.Slug == r.Site() {
			domain = s.Domain
		}
	}
	if domain == "" {
		return false
	}
	fetch := e.Fetch
	if fetch == nil {
		fetch = fetchLocal
	}
	code, body, err := fetch(ctx, domain, r.Path)
	if err != nil || code != http.StatusOK || !leakContentRe.Match(body) {
		return false
	}
	where := clip(domain + r.Path)
	e.mu.Lock()
	e.init()
	e.noteLocked(store.ShieldEvent{At: e.now(), IP: r.IP.String(), Rule: "leak", Action: "leak", Detail: where}, 0)
	e.mu.Unlock()
	log.Printf("shield: fișier sensibil public: %s", where)
	if e.Notify != nil {
		e.Notify("⚠️ Fișier sensibil public: "+domain,
			fmt.Sprintf("%s poate fi citit de oricine și tocmai a fost descărcat de %s.\nȘterge-l sau mută-l în afara directorului public, apoi schimbă parolele și cheile din el.", where, r.IP))
	}
	return true
}
