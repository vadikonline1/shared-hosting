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

func TestRustSite(t *testing.T) {
	e := newEnv(t)
	e.login()
	d := t.TempDir()
	spool := filepath.Join(d, "siteusers")
	os.MkdirAll(spool, 0o700)
	m := e.srv.Sites
	m.SiteUsers = &siteusers.Client{Spool: spool, Result: filepath.Join(d, "r.json"), Root: e.root, Wait: 5 * time.Second}
	version := ""
	// Rust only: no Python versions at all.
	m.Python = &sites.Python{File: filepath.Join(d, "apps.json"), Status: filepath.Join(d, "status.json"), LogDir: d,
		Rust: func() string { return version }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var seen []siteusers.Request
	go fakeRoot(ctx, spool, e.root, &seen)
	app := func() pyapp.App {
		t.Helper()
		var v struct{ Apps []pyapp.App }
		b, err := os.ReadFile(m.Python.File)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &v); err != nil || len(v.Apps) != 1 {
			t.Fatalf("%v: %s", err, b)
		}
		return v.Apps[0]
	}

	if _, body := e.get("/sites"); strings.Contains(body, `value="rust"`) {
		t.Fatal("offered without a compiler")
	}
	if _, body := e.post("/sites", url_("domain", "rs.ro", "kind", "rust")); !strings.Contains(body, "nu sunt activate") {
		t.Fatalf("without Rust: %s", body)
	}
	version = "1.99.0"
	if _, body := e.get("/sites"); !strings.Contains(body, `value="rust"`) || strings.Contains(body, `value="python"`) || !strings.Contains(body, "Rust 1.99.0") {
		t.Fatal("the form must offer Rust and not Python")
	}
	if _, body := e.post("/sites", url_("domain", "rs.ro", "kind", "rust", "rs_sample", "axum", "py_sample", "django", "env", "A=1")); !strings.Contains(body, "Site creat: rs.ro") {
		t.Fatalf("create: %s", body)
	}
	src, err := os.ReadFile(filepath.Join(e.root, "rs.ro", "app", "src", "main.rs"))
	if err != nil || !strings.Contains(string(src), "axum") {
		t.Fatalf("sample: %v", err)
	}
	a := app()
	if a.Lang != pyapp.LangRust || a.Mode != pyapp.ModeCargo || a.Python != "" || len(a.Env) != 1 || a.Validate() != nil {
		t.Fatalf("%+v: %v", a, a.Validate())
	}

	status := func(s pyapp.Status) {
		s.Domain = "rs.ro"
		b, _ := json.Marshal([]pyapp.Status{s})
		if err := os.WriteFile(m.Python.Status, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status(pyapp.Status{State: pyapp.StateRunning, Message: "versiunea nouă nu s-a compilat"})
	if _, body := e.get("/sites/1"); !strings.Contains(body, "versiunea nouă nu s-a compilat") || !strings.Contains(body, "Compilează din nou") || strings.Contains(body, `name="py_version"`) {
		t.Fatalf("page: %s", body)
	}
	status(pyapp.Status{State: pyapp.StateRunning, Building: true})
	if _, body := e.get("/sites/1"); !strings.Contains(body, "cea veche răspunde") {
		t.Fatalf("page while building: %s", body)
	}

	if _, body := e.post("/sites/1/app", url_("py_mode", "wsgi")); strings.Contains(body, "Setări salvate") {
		t.Error("Python mode accepted")
	}
	if _, body := e.post("/sites/1/app", url_("py_mode", "cargo", "py_target", "--release")); strings.Contains(body, "Setări salvate") {
		t.Error("option accepted as a program")
	}
	if _, body := e.post("/sites/1/app", url_("py_mode", "cargo", "py_target", "web", "py_static", "assets")); !strings.Contains(body, "Setări salvate") {
		t.Fatalf("settings: %s", body)
	}
	if got := app(); got.Target != "web" || got.Setup != a.Setup+1 {
		t.Errorf("%+v", got)
	}
	setup := app().Setup
	if _, body := e.post("/sites/1/app/install", url_()); !strings.Contains(body, "rămâne pornită") {
		t.Errorf("rebuild: %s", body)
	}
	if app().Setup != setup+1 {
		t.Error("no new build")
	}
}
