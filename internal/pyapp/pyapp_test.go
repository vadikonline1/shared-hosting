package pyapp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func write(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for n, s := range files {
		p := filepath.Join(dir, n)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDetect(t *testing.T) {
	for name, c := range map[string]struct {
		files        map[string]string
		mode         string
		kind, target string
	}{
		"django":         {map[string]string{"manage.py": "", "shop/wsgi.py": "", "shop/asgi.py": "", "app.py": "app = Flask(x)"}, ModeAuto, ModeWSGI, "shop.wsgi:application"},
		"django asgi":    {map[string]string{"manage.py": "", "shop/wsgi.py": "", "shop/asgi.py": ""}, ModeASGI, ModeASGI, "shop.asgi:application"},
		"flask":          {map[string]string{"app.py": "from flask import Flask\napp = Flask(__name__)\n"}, ModeAuto, ModeWSGI, "app:app"},
		"flask name":     {map[string]string{"main.py": "import flask\nserver = flask.Flask(__name__)\n"}, ModeAuto, ModeWSGI, "main:server"},
		"flask factory":  {map[string]string{"app/__init__.py": "from flask import Flask\ndef create_app(cfg=None):\n    app = Flask(__name__)\n    return app\n"}, ModeAuto, ModeWSGI, "app:create_app()"},
		"fastapi":        {map[string]string{"main.py": "from fastapi import FastAPI\n\napi: FastAPI = FastAPI(title='x')\n"}, ModeAuto, ModeASGI, "main:api"},
		"fastapi pkg":    {map[string]string{"app/main.py": "import fastapi\napp = fastapi.FastAPI()\n"}, ModeAuto, ModeASGI, "app.main:app"},
		"raw wsgi":       {map[string]string{"wsgi.py": "def application(environ, start_response):\n  pass\n"}, ModeAuto, ModeWSGI, "wsgi:application"},
		"raw asgi":       {map[string]string{"main.py": "async def app(scope, receive, send):\n  pass\n"}, ModeAuto, ModeASGI, "main:app"},
		"falcon asgi":    {map[string]string{"app.py": "import falcon.asgi\napp = falcon.asgi.App()\n"}, ModeAuto, ModeASGI, "app:app"},
		"indented":       {map[string]string{"main.py": "def f():\n    app = Flask(__name__)\n"}, ModeAuto, "", ""},
		"wrong mode":     {map[string]string{"app.py": "app = Flask(__name__)\n"}, ModeASGI, "", ""},
		"needs argument": {map[string]string{"app.py": "def create_app(cfg):\n    pass\n"}, ModeAuto, "", ""},
		"nothing":        {map[string]string{"x.py": "app = Flask(__name__)\n"}, ModeAuto, "", ""},
	} {
		kind, target := Detect(write(t, t.TempDir(), c.files), c.mode)
		if kind != c.kind || target != c.target {
			t.Errorf("%s: %q %q, want %q %q", name, kind, target, c.kind, c.target)
		}
	}
}

func TestDetectSkipsSpecialFiles(t *testing.T) {
	d := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(d, "main.py"), 0o600); err != nil {
		t.Skip(err)
	}
	// Opening a FIFO would block; the site user can only hurt itself, but
	// the application must still end up as "failed".
	done := make(chan struct{})
	go func() { Detect(d, ModeAuto); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked on a FIFO")
	}
}

func good() App {
	return App{Domain: "a.ro", Slug: "a_ro", Port: 20000, Python: "3.14", Mode: ModeAuto, Workers: 2}
}

func TestValidate(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*App){
		"domain":   func(a *App) { a.Domain = "../x" },
		"slug":     func(a *App) { a.Slug = "root;" },
		"port":     func(a *App) { a.Port = 80 },
		"python":   func(a *App) { a.Python = "3.14/../../x" },
		"python 2": func(a *App) { a.Python = "2.7" },
		"mode":     func(a *App) { a.Mode = "php" },
		"command":  func(a *App) { a.Mode = ModeCommand },
		"newline":  func(a *App) { a.PostInstall = "a\nb" },
		"target":   func(a *App) { a.Target = "main:app --reload" },
		"option":   func(a *App) { a.Target = "--config=x:y" },
		"workers":  func(a *App) { a.Workers = 99 },
		"env":      func(a *App) { a.Env = []string{"A B=1"} },
	} {
		a := good()
		f(&a)
		if a.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for d, ok := range map[string]bool{"staticfiles": true, "web/static": true, "": false, ".": false, "..": false, "a/../b": false,
		".git": false, "/etc": false, "a b": false, "a/": false} {
		if ValidPublicDir(d) != ok {
			t.Errorf("ValidPublicDir(%q) != %v", d, ok)
		}
	}
}

func TestVersions(t *testing.T) {
	root, usr := t.TempDir(), t.TempDir()
	exe := func(p string) {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755)
	}
	exe(filepath.Join(root, "3.14", "bin", "python3"))
	exe(filepath.Join(root, "store", "bin", "python3"))
	os.MkdirAll(filepath.Join(root, "3.13"), 0o755) // broken install
	exe(filepath.Join(usr, "bin", "python3.12"))
	os.MkdirAll(filepath.Join(usr, "lib", "python3.12", "ensurepip"), 0o755)
	exe(filepath.Join(usr, "bin", "python3.11")) // no venv support
	exe(filepath.Join(usr, "bin", "python3.12-config"))
	exe(filepath.Join(usr, "bin", "python3.8"))
	os.MkdirAll(filepath.Join(usr, "lib", "python3.8", "ensurepip"), 0o755)
	if got := strings.Join(versions(root, usr), " "); got != "3.14 3.12" {
		t.Fatalf("versions %q", got)
	}
}

func TestChildEnvAndArgs(t *testing.T) {
	a := good()
	a.Env = []string{"PORT=1", "HOST=0.0.0.0", "SECRET=a=b"}
	c := &child{app: a, home: "/home/a.ro", venv: "/home/a.ro/venv"}
	env := " " + strings.Join(c.env(), " ") + " "
	for _, w := range []string{" PORT=20000 ", " HOST=0.0.0.0 ", " SECRET=a=b ", " PATH=/home/a.ro/venv/bin:", " SITE=a.ro "} {
		if !strings.Contains(env, w) {
			t.Errorf("missing %q in %s", w, env)
		}
	}
	if strings.Contains(env, " PORT=1 ") || strings.Contains(env, " HOST=127.0.0.1 ") {
		t.Errorf("env %s", env)
	}
	if got := strings.Join(c.argv(ModeWSGI, "a:b()"), " "); !strings.Contains(got, "gunicorn --bind fd://3 --workers 2") || !strings.HasSuffix(got, " a:b()") {
		t.Error(got)
	}
	if got := strings.Join(c.argv(ModeASGI, "a:mk()"), " "); !strings.Contains(got, "uvicorn --fd 3") || !strings.HasSuffix(got, "--factory a:mk") {
		t.Error(got)
	}
}

// TestMain also plays `hpanel py-exec` for the daemon tests: FAKE_APP says
// what the application does.
func TestMain(m *testing.M) {
	if os.Getenv("FAKE_APP") == "" {
		os.Exit(m.Run())
	}
	var r request
	_ = json.NewDecoder(os.Stdin).Decode(&r)
	ctl := os.NewFile(fdControl, "ctl")
	if r.Build { // Rust: slow, and Setup 2 does not compile
		fmt.Fprintln(ctl, msgInstall)
		time.Sleep(500 * time.Millisecond)
		if r.App.Target == "never" {
			fmt.Fprintln(ctl, msgError+"cargo a eșuat")
			os.Exit(1)
		}
		if r.App.Setup == 2 {
			fmt.Fprintln(ctl, msgWarn+"nu s-a compilat")
		}
		os.Exit(0)
	}
	fmt.Fprintln(ctl, msgInstall)
	if r.App.Target == "broken:app" {
		fmt.Fprintln(ctl, msgError+"pip a eșuat")
		os.Exit(1)
	}
	fmt.Fprintln(ctl, msgStart)
	if _, err := bufio.NewReader(ctl).ReadString('\n'); err != nil {
		os.Exit(1)
	}
	ctl.Close()
	fmt.Println("log: pornit", r.App.Restart)
	if r.App.Target == "crash:app" {
		os.Exit(3)
	}
	var l net.Listener
	var err error
	if r.App.ownPort() {
		l, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", r.App.Port))
	} else {
		l, err = net.FileListener(os.NewFile(fdListen, "l"))
	}
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	_ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, "app %d", r.App.Restart+100*r.App.Setup) }))
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func fetch(port int) string {
	c := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return fmt.Sprint(resp.StatusCode, " ", string(b))
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("timeout: " + what)
}

func TestDaemon(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{File: filepath.Join(dir, "apps.json"), Status: filepath.Join(dir, "status.json"), LogDir: dir, Root: dir, poll: 20 * time.Millisecond}
	d.command = func(r request) (*exec.Cmd, error) {
		b, _ := json.Marshal(r)
		c := exec.Command(os.Args[0])
		c.Env, c.Stdin = []string{"FAKE_APP=1"}, strings.NewReader(string(b))
		return c, nil
	}
	mk := func(slug string, port int) App {
		a := good()
		a.Domain, a.Slug, a.Port = slug+".ro", slug, port
		return a
	}
	ok, crash, broken, cmd := mk("ok", freePort(t)), mk("crash", freePort(t)), mk("broken", freePort(t)), mk("cmd", freePort(t))
	crash.Target, broken.Target = "crash:app", "broken:app"
	cmd.Mode, cmd.Command = ModeCommand, "x"
	bad := mk("bad", 80)
	save := func(apps ...App) {
		if err := Write(d.File, apps); err != nil {
			t.Fatal(err)
		}
	}
	state := func(dom string) Status { m, _ := ReadStatus(d.Status); return m[dom] }
	save(ok, crash, broken, cmd, bad)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()

	eventually(t, "ok serves", func() bool { return fetch(ok.Port) == "200 app 0" })
	eventually(t, "command serves", func() bool { return fetch(cmd.Port) == "200 app 0" })
	eventually(t, "running", func() bool { return state("ok.ro").State == StateRunning })
	eventually(t, "broken", func() bool { return state("broken.ro").State == StateFailed })
	if m := state("broken.ro").Message; m != "pip a eșuat" {
		t.Errorf("message %q", m)
	}
	eventually(t, "crash", func() bool { return strings.Contains(state("crash.ro").Message, "exit status 3") })
	if got := fetch(broken.Port); !strings.HasPrefix(got, "503 ") {
		t.Errorf("broken: %s", got)
	}
	eventually(t, "crash retried", func() bool {
		b, _ := os.ReadFile(LogPath(dir, "crash.ro"))
		return strings.Count(string(b), "log: pornit") >= 2
	})
	if _, there := func() (Status, bool) { m, _ := ReadStatus(d.Status); s, o := m["bad.ro"]; return s, o }(); there {
		t.Error("invalid application accepted")
	}
	// While the application runs, nobody else can take the port.
	if l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", ok.Port)); err == nil {
		l.Close()
		t.Error("port is free")
	}

	ok.Restart, cmd.Restart = 1, 1
	save(ok, crash, broken, cmd)
	eventually(t, "restart", func() bool { return fetch(ok.Port) == "200 app 1" && fetch(cmd.Port) == "200 app 1" })

	ok.Stopped = true
	save(ok, cmd)
	eventually(t, "stopped", func() bool { return state("ok.ro").State == StateStopped })
	if got := fetch(ok.Port); !strings.HasPrefix(got, "503 ") {
		t.Errorf("stopped: %s", got)
	}
	ok.Stopped = false
	save(ok, cmd)
	eventually(t, "started again", func() bool { return fetch(ok.Port) == "200 app 1" })

	save(ok)
	eventually(t, "removed", func() bool { m, _ := ReadStatus(d.Status); return len(m) == 1 })
	if got := fetch(cmd.Port); !strings.Contains(got, "refused") {
		t.Errorf("removed site: %s", got)
	}
	if _, err := os.Stat(LogPath(dir, "cmd.ro")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("log kept: %v", err)
	}
	cancel()
	<-done
	if got := fetch(ok.Port); !strings.Contains(got, "refused") {
		t.Errorf("after the end: %s", got)
	}
}

func TestDaemonRust(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{File: filepath.Join(dir, "apps.json"), Status: filepath.Join(dir, "status.json"), LogDir: dir, Root: dir, poll: 20 * time.Millisecond}
	d.command = func(r request) (*exec.Cmd, error) {
		b, _ := json.Marshal(r)
		c := exec.Command(os.Args[0])
		c.Env, c.Stdin = []string{"FAKE_APP=1"}, strings.NewReader(string(b))
		return c, nil
	}
	a := App{Domain: "rs.ro", Slug: "rs", Port: freePort(t), Lang: LangRust, Mode: ModeCargo, Workers: 1}
	never := App{Domain: "nu.ro", Slug: "nu", Port: freePort(t), Lang: LangRust, Mode: ModeCargo, Workers: 1, Target: "never"}
	save := func() {
		if err := Write(d.File, []App{a, never}); err != nil {
			t.Fatal(err)
		}
	}
	state := func(dom string) Status { m, _ := ReadStatus(d.Status); return m[dom] }
	save()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	eventually(t, "503 while it is built", func() bool {
		return strings.HasPrefix(fetch(a.Port), "503 ") && state("rs.ro").State == StateInstalling
	})
	eventually(t, "runs", func() bool { return fetch(a.Port) == "200 app 0" && state("rs.ro").State == StateRunning })
	eventually(t, "first build failed", func() bool { s := state("nu.ro"); return s.State == StateFailed && s.Message == "cargo a eșuat" })

	// A new build: the old version answers until it is ready.
	a.Setup = 1
	save()
	eventually(t, "building", func() bool { return state("rs.ro").Building })
	if got := fetch(a.Port); got != "200 app 0" {
		t.Errorf("while building: %s", got)
	}
	eventually(t, "new version", func() bool { return fetch(a.Port) == "200 app 100" })
	eventually(t, "built", func() bool { s := state("rs.ro"); return !s.Building && s.State == StateRunning && s.Message == "" })

	// A failed one changes nothing but the message.
	a.Setup = 2
	save()
	eventually(t, "warning", func() bool { s := state("rs.ro"); return s.State == StateRunning && s.Message == "nu s-a compilat" })
	if got := fetch(a.Port); got != "200 app 100" {
		t.Errorf("after a failed build: %s", got)
	}

	// Stopping ends a build in progress too.
	a.Setup, a.Stopped = 3, false
	save()
	eventually(t, "building again", func() bool { return state("rs.ro").Building })
	a.Stopped = true
	save()
	eventually(t, "stopped", func() bool { s := state("rs.ro"); return s.State == StateStopped && !s.Building })
}

func TestCargoBins(t *testing.T) {
	bins := cargoBins(strings.NewReader(`{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"x"},"executable":null}
not json
{"reason":"compiler-artifact","target":{"kind":["custom-build"],"name":"build-script-build"},"executable":"/t/bs"}
{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"web"},"executable":"/t/web"}
{"reason":"compiler-artifact","target":{"kind":["bin"],"name":"cli"},"executable":"/t/cli"}
{"reason":"build-finished","success":true}`))
	if len(bins) != 2 || bins["web"] != "/t/web" {
		t.Fatalf("%v", bins)
	}
	if _, err := pickBin(bins, "", ""); err == nil || !strings.Contains(err.Error(), "cli, web") {
		t.Errorf("%v", err)
	}
	if n, _ := pickBin(bins, "", defaultRun("[package]\nname=\"a\"\ndefault-run = \"web\"\n")); n != "web" {
		t.Errorf("default-run: %q", n)
	}
	if n, _ := pickBin(bins, "cli", "web"); n != "cli" {
		t.Errorf("target: %q", n)
	}
	if n, _ := pickBin(map[string]string{"one": "/t/one"}, "", ""); n != "one" {
		t.Errorf("single: %q", n)
	}
	if _, err := pickBin(nil, "", ""); err == nil {
		t.Error("library accepted")
	}
}

func TestValidateRust(t *testing.T) {
	ok := App{Domain: "a.ro", Slug: "a_ro", Port: 20000, Lang: LangRust, Mode: ModeCargo, Workers: 1, Target: "my-server"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*App){
		"lang":        func(a *App) { a.Lang = "go" },
		"python mode": func(a *App) { a.Mode = ModeWSGI },
		"command":     func(a *App) { a.Mode = ModeCommand },
		"option":      func(a *App) { a.Target = "--manifest-path=/x" },
		"path":        func(a *App) { a.Target = "../x" },
	} {
		a := ok
		f(&a)
		if a.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	py := good()
	py.Mode = ModeCargo
	if py.Validate() == nil {
		t.Error("cargo accepted for Python")
	}
}

func TestLoadRefusesLinks(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "real"), []byte(`{"apps":[]}`), 0o600)
	os.Symlink("real", filepath.Join(d, "link"))
	if _, err := load(filepath.Join(d, "real")); err != nil {
		t.Fatal(err)
	}
	if _, err := load(filepath.Join(d, "link")); err == nil {
		t.Fatal("followed a link")
	}
}

func TestLogRotates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	l, err := openLog(p)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1<<20)
	for i := 0; i < 8; i++ {
		l.Write(b)
	}
	l.Close()
	a, _ := os.Stat(p)
	o, err := os.Stat(p + ".1")
	if err != nil || a.Size() > maxLog || o.Size() > maxLog+1<<20 {
		t.Fatalf("%v %v %v", a, o, err)
	}
}

func TestSiteIdentity(t *testing.T) {
	if _, _, _, err := ids("/home", App{Domain: "nu-exista.ro", Slug: "nu_exista_ro"}); err == nil {
		t.Fatal("unknown user accepted")
	}
}
