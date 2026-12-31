package web

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/pyapp"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/siteusers"
)

func TestPythonSite(t *testing.T) {
	e := newEnv(t)
	e.login()
	d := t.TempDir()
	if _, body := e.post("/sites", url_("domain", "py.ro", "kind", "python")); !strings.Contains(body, "nu sunt activate") {
		t.Fatalf("without Python: %s", body)
	}
	spool := filepath.Join(d, "siteusers")
	os.MkdirAll(spool, 0o700)
	m := e.srv.Sites
	m.SiteUsers = &siteusers.Client{Spool: spool, Result: filepath.Join(d, "r.json"), Root: e.root, Wait: 5 * time.Second}
	m.Python = &sites.Python{File: filepath.Join(d, "apps.json"), Status: filepath.Join(d, "status.json"), LogDir: d,
		Versions: func() []string { return []string{"3.14", "3.12"} }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var seen []siteusers.Request
	go fakeRoot(ctx, spool, e.root, &seen)
	apps := func() []pyapp.App {
		var v struct{ Apps []pyapp.App }
		b, err := os.ReadFile(m.Python.File)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		return v.Apps
	}

	if _, body := e.get("/sites"); !strings.Contains(body, `value="python"`) || !strings.Contains(body, "Python 3.12") {
		t.Fatal("no Python in the form")
	}
	if _, body := e.post("/sites", url_("domain", "rau.ro", "kind", "python", "py_version", "3.8")); !strings.Contains(body, "nu e instalat") {
		t.Fatalf("missing version accepted: %s", body)
	}
	if _, body := e.post("/sites", url_("domain", "py.ro", "kind", "python", "py_version", "3.12", "py_sample", "django", "env", "A=1")); !strings.Contains(body, "Site creat: py.ro") {
		t.Fatalf("create: %s", body)
	}
	if _, err := os.Stat(filepath.Join(e.root, "py.ro", "app", "proiect", "settings.py")); err != nil {
		t.Fatal(err)
	}
	// Before OLS loads the configuration, or it ignores the context.
	if fi, err := os.Stat(filepath.Join(e.root, "py.ro", "app", "staticfiles")); err != nil || !fi.IsDir() {
		t.Fatal("no static directory")
	}
	l := apps()
	if len(l) != 1 {
		t.Fatalf("apps %+v", l)
	}
	a := l[0]
	if a.Domain != "py.ro" || a.Slug != "py_ro" || a.Python != "3.12" || a.Mode != "auto" || a.Port != 20000 || a.Workers != 2 || a.Stopped ||
		len(a.Env) != 2 || !strings.HasPrefix(a.Env[0], "SECRET_KEY=") || a.Env[1] != "A=1" || !strings.Contains(a.PostInstall, "migrate") || a.Validate() != nil {
		t.Fatalf("app %+v", a)
	}
	if fi, _ := os.Stat(m.Python.File); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	vh, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_py_ro.conf"))
	for _, w := range []string{"127.0.0.1:20000", "context /static/ {", "$VH_ROOT/app/staticfiles/"} {
		if !strings.Contains(string(vh), w) {
			t.Errorf("vhost without %q:\n%s", w, vh)
		}
	}

	// The page shows the daemon's state and the log.
	st, _ := json.Marshal([]pyapp.Status{{Domain: "py.ro", State: "failed", Message: "nu am găsit <aplicația>", Since: time.Now()}})
	os.WriteFile(m.Python.Status, st, 0o600)
	os.WriteFile(filepath.Join(d, "py.ro.log"), []byte("Traceback: boom\n"), 0o600)
	if _, body := e.get("/sites/1"); !strings.Contains(body, "nu am găsit &lt;aplicația&gt;") || !strings.Contains(body, "Reinstalează pachetele") || !strings.Contains(body, "Python 3.12") {
		t.Fatalf("page: %s", body)
	}
	if _, body := e.get("/sites/1/logs"); !strings.Contains(body, "Traceback: boom") {
		t.Fatal("no log")
	}
	os.WriteFile(filepath.Join(d, "py.ro.log.1"), []byte("before\n"), 0o600)
	if _, body := e.get("/sites/1/logs/download?f=app"); body != "before\nTraceback: boom\n" {
		t.Fatalf("download %q", body)
	}

	form := func(kv ...string) map[string][]string {
		v := url_("py_version", "3.14", "py_mode", "command", "py_workers", "3", "cmd", "python x.py", "py_static", "app/pub/", "py_media", "")
		for i := 0; i < len(kv); i += 2 {
			v[kv[i]] = []string{kv[i+1]}
		}
		return v
	}
	if _, body := e.post("/sites/1/app", form("cmd", "")); !strings.Contains(body, "completează comanda") {
		t.Errorf("empty command accepted: %s", body)
	}
	if _, body := e.post("/sites/1/app", form("py_static", "../../etc")); !strings.Contains(body, "directorul static") {
		t.Errorf("static outside app/ accepted: %s", body)
	}
	if got := apps()[0]; got.Mode != "auto" {
		t.Fatalf("a refused form changed the site: %+v", got)
	}
	e.post("/sites/1/app", form())
	if got := apps()[0]; got.Mode != "command" || got.Command != "python x.py" || got.Python != "3.14" || got.Workers != 3 || got.Setup != a.Setup+1 {
		t.Fatalf("after the change %+v", got)
	}
	vh, _ = os.ReadFile(filepath.Join(e.conf, "vhosts", "site_py_ro.conf"))
	if !strings.Contains(string(vh), "$VH_ROOT/app/pub/") {
		t.Errorf("static dir:\n%s", vh)
	}

	b4 := apps()[0]
	e.post("/sites/1/app/restart", url_())
	e.post("/sites/1/app/install", url_())
	if got := apps()[0]; got.Restart != b4.Restart+1 || got.Setup != b4.Setup+1 {
		t.Errorf("restart/install %+v", got)
	}
	e.post("/sites/1/app/stop", url_())
	if !apps()[0].Stopped {
		t.Error("not stopped")
	}
	e.post("/sites/1/app/start", url_())
	e.post("/sites/1/suspend", url_("on", "1"))
	if !apps()[0].Stopped {
		t.Error("runs while suspended")
	}
	e.post("/sites/1/suspend", url_("on", "0"))
	if apps()[0].Stopped {
		t.Error("not started again")
	}

	os.WriteFile(m.Python.Status, []byte("[]"), 0o600)
	e.post("/sites/1/delete", url_("confirm", "py.ro"))
	if n := len(apps()); n != 0 {
		t.Errorf("%d apps after delete", n)
	}
	if _, err := os.Stat(filepath.Join(e.root, "py.ro")); !os.IsNotExist(err) {
		t.Error("directory kept")
	}
}
