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

// Daemon is the root service that keeps the Python and Rust sites running.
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
	command func(request) (*exec.Cmd, error)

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

func (d *Daemon) execAs(req request) (*exec.Cmd, error) {
	uid, gid, home, err := ids(d.Root, req.App)
	if err != nil {
		return nil, err
	}
	req.Home = home
	b, _ := json.Marshal(req)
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
	warn string           // shown while it runs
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
	buildMemory = 3 << 30 // rustc needs more than most programs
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

// proc is one started `hpanel py-exec`.
type proc struct {
	cmd    *exec.Cmd
	cg     *cgroup
	ctl    *os.File
	out    *logFile
	copied chan struct{}
	exited chan error
	msgs   chan string // closed when the child closes the control socket
	quit   chan struct{}
}

// launch starts req; sock is the site's socket or /dev/null.
func (r *runner) launch(req request, sock *os.File, cgName string, memory int64) (*proc, error) {
	cmd, err := r.d.command(req)
	if err != nil {
		return nil, err
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	_ = syscall.SetNonblock(pair[0], true)
	ctl, theirs := os.NewFile(uintptr(pair[0]), "control"), os.NewFile(uintptr(pair[1]), "control-child")
	defer theirs.Close()
	out, err := openLog(LogPath(r.d.LogDir, req.App.Domain))
	if err != nil {
		ctl.Close()
		return nil, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		ctl.Close()
		out.Close()
		return nil, err
	}
	defer pw.Close()
	cmd.ExtraFiles = []*os.File{sock, theirs}
	cmd.Stdout, cmd.Stderr = pw, pw
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	p := &proc{cmd: cmd, ctl: ctl, out: out, copied: make(chan struct{}), exited: make(chan error, 1), msgs: make(chan string), quit: make(chan struct{})}
	p.cg = r.d.cg.open(cgName, memory, r.d.Pids)
	p.cg.attach(cmd.SysProcAttr)
	if err := cmd.Start(); err != nil {
		pr.Close()
		ctl.Close()
		out.Close()
		p.cg.close()
		return nil, err
	}
	go func() {
		defer close(p.copied)
		_, _ = io.Copy(out, pr) // ends when the last process closes it
		pr.Close()
	}()
	go func() { p.exited <- cmd.Wait() }()
	go func() {
		defer close(p.msgs)
		sc := bufio.NewScanner(ctl)
		for sc.Scan() {
			select {
			case p.msgs <- sc.Text():
			case <-p.quit:
				return
			}
		}
	}()
	return p, nil
}

// stop ends the process and everything it started.
func (p *proc) stop(grace time.Duration) {
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-p.exited:
	case <-time.After(grace):
	}
	p.killRest()
}

// killRest ends what the main process left behind.
func (p *proc) killRest() {
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	p.cg.kill()
}

// close releases everything, after stop or killRest.
func (p *proc) close() {
	select {
	case <-p.copied:
	case <-time.After(time.Second):
	}
	close(p.quit)
	p.ctl.Close()
	p.out.Close()
	p.cg.close()
}

// drain gives the messages still on their way when the process ended.
func (p *proc) drain(each func(string)) {
	t := time.After(time.Second)
	for p.msgs != nil {
		select {
		case m, ok := <-p.msgs:
			if !ok {
				p.msgs = nil
				return
			}
			each(m)
		case <-t:
			return
		}
	}
}

// startBuild compiles a Rust site's program, in its own cgroup: it needs
// more memory than the program itself.
func (r *runner) startBuild(a App) (*proc, error) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	defer null.Close()
	return r.launch(request{App: a, Home: filepath.Join(r.d.Root, a.Domain), Build: true}, null, siteusers.UserName(a.Slug)+".build", buildMemory)
}

// buildFirst makes the program ready before it starts. stop = give up
// (the end or new settings).
func (r *runner) buildFirst(ctx context.Context, a App) (stop bool, err error) {
	p, err := r.startBuild(a)
	if err != nil {
		return false, err
	}
	defer p.close()
	fatal := ""
	on := func(m string) {
		switch {
		case m == msgInstall:
			r.set(StateInstalling, "")
		case strings.HasPrefix(m, msgWarn):
			r.warn = oneLine(strings.TrimPrefix(m, msgWarn))
		case strings.HasPrefix(m, msgError):
			fatal = oneLine(strings.TrimPrefix(m, msgError))
		}
	}
	for {
		select {
		case <-ctx.Done():
			p.stop(stopWait)
			return true, ctx.Err()
		case <-r.changed:
			p.stop(stopWait)
			return true, nil
		case m, ok := <-p.msgs:
			if !ok {
				p.msgs = nil
				continue
			}
			on(m)
		case err := <-p.exited:
			p.killRest()
			p.drain(on)
			if err != nil && fatal == "" {
				fatal = "compilarea s-a oprit: " + err.Error()
			}
			if fatal != "" {
				r.set(StateFailed, fatal)
				return false, errSetup
			}
			return false, nil
		}
	}
}

// runOnce runs the application until it ends (an error) or its settings
// change (nil).
func (r *runner) runOnce(ctx context.Context, a App) error {
	r.warn = ""
	r.set(StateStarting, "")
	if a.builds() {
		if stop, err := r.buildFirst(ctx, a); stop || err != nil {
			return err
		}
		r.set(StateStarting, "")
	}
	if err := r.listen(); err != nil {
		return fmt.Errorf("portul %d nu e liber", r.port)
	}
	var sock *os.File
	var err error
	if a.ownPort() {
		sock, err = os.Open(os.DevNull)
	} else {
		sock, err = r.hold.File()
	}
	if err != nil {
		return err
	}
	defer sock.Close()
	// Passing the socket to a child makes it blocking for everyone who
	// shares it, and a server waiting in a blocking accept can't be closed.
	// So the 503 page pauses here; visitors wait a few milliseconds.
	r.stopPage()
	p, err := r.launch(request{App: a, Home: filepath.Join(r.d.Root, a.Domain)}, sock, siteusers.UserName(a.Slug), r.d.Memory)
	r.serveDown()
	if err != nil {
		return err
	}
	defer p.close()

	// A new version of a Rust site is compiled while the old one runs.
	var next *proc
	var nextApp App
	nextWarn := ""
	endNext := func() {
		if next != nil {
			next.stop(stopWait)
			next.close()
			next = nil
			r.building(false)
		}
	}
	defer endNext()

	var up <-chan time.Time
	setupErr := ""
	for {
		var nextMsgs chan string
		var nextExited chan error
		if next != nil {
			nextMsgs, nextExited = next.msgs, next.exited
		}
		select {
		case <-ctx.Done():
			p.stop(stopWait)
			return ctx.Err()
		case <-r.changed:
			n := r.current()
			endNext()
			if a.builds() && n.builds() && !n.Stopped && n.Setup != a.Setup {
				if next, err = r.startBuild(n); err == nil {
					nextApp, nextWarn = n, ""
					r.building(true)
					continue
				}
				next = nil
			}
			p.stop(stopWait)
			return nil
		case m, ok := <-nextMsgs:
			if !ok {
				next.msgs = nil
			} else if w, is := strings.CutPrefix(m, msgWarn); is {
				nextWarn = oneLine(w)
			}
		case err := <-nextExited:
			next.killRest()
			next.drain(func(m string) {
				if w, is := strings.CutPrefix(m, msgWarn); is {
					nextWarn = oneLine(w)
				}
			})
			next.close()
			next = nil
			r.building(false)
			if err != nil && nextWarn == "" {
				nextWarn = "compilarea s-a oprit: " + err.Error()
			}
			same := a
			same.Setup, same.Target, same.PostInstall = nextApp.Setup, nextApp.Target, nextApp.PostInstall
			if nextWarn == "" || !reflect.DeepEqual(same, nextApp) {
				p.stop(stopWait)
				return nil
			}
			// It failed: the version that works stays.
			a, r.warn = nextApp, nextWarn
			if up == nil {
				r.set(StateRunning, r.warn)
			}
		case m, ok := <-p.msgs:
			switch {
			case !ok:
				p.msgs = nil
			case m == msgInstall:
				r.set(StateInstalling, "")
			case m == msgStart:
				r.set(StateStarting, "")
				r.stopPage()
				up = time.After(3 * time.Second)
				if a.ownPort() {
					r.release()
					up = time.After(time.Second)
				}
				_, _ = io.WriteString(p.ctl, "ok\n")
			case strings.HasPrefix(m, msgError):
				setupErr = oneLine(strings.TrimPrefix(m, msgError))
			}
		case <-up:
			if a.ownPort() && !listening(r.port) {
				r.set(StateStarting, fmt.Sprintf("aplicația nu ascultă încă pe 127.0.0.1:%d; portul trebuie citit din variabila PORT", r.port))
				up = time.After(2 * time.Second)
				continue
			}
			up = nil
			r.set(StateRunning, r.warn)
		case err := <-p.exited:
			// Workers left behind would keep the socket.
			p.killRest()
			p.drain(func(m string) {
				if strings.HasPrefix(m, msgError) {
					setupErr = oneLine(strings.TrimPrefix(m, msgError))
				}
			})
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

func listening(port int) bool {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// building reports a compilation that runs beside the application.
func (r *runner) building(on bool) {
	r.mu.Lock()
	diff := r.status.Building != on
	r.status.Building = on
	r.mu.Unlock()
	if diff {
		r.d.report()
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
