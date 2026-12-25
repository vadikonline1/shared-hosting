package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/osupdate"
)

func TestSystemUpdates(t *testing.T) {
	e := newEnv(t)
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "run"), 0o700)
	e.srv.OS = osupdate.NewPaths(d, d)
	e.login()
	if _, body := e.get("/settings"); strings.Contains(body, `id="system"`) {
		t.Fatal("card shown although root never reported")
	}
	if _, body := e.post("/settings/system/install", url.Values{}); !strings.Contains(body, "nu a pornit încă") {
		t.Fatal("request without the root unit")
	}
	os.WriteFile(e.srv.OS.State, []byte(`{"since":"2026-12-25T01:00:00Z","reboot_needed":true,"runs":[{"at":"2026-12-25T02:00:00Z","ok":true,"changes":[{"name":"openssl","old":"3.0-1","new":"3.0-2"}]}]}`), 0o600)
	if _, body := e.get("/settings"); !strings.Contains(body, "3.0-1 → 3.0-2") || !strings.Contains(body, "trebuie repornit") {
		t.Fatal("state not shown")
	}
	if _, body := e.post("/settings/system", url.Values{"hour": {"25"}, "on": {"1"}}); !strings.Contains(body, "între 0 și 23") {
		t.Fatal("bad hour accepted")
	}
	e.post("/settings/system", url.Values{"hour": {"2"}, "reboot": {"1"}})
	if s := e.srv.OS.Load(); s != (osupdate.Settings{Hour: 2, Reboot: true}) {
		t.Fatalf("%+v", s)
	}
	e.post("/settings/system/install", url.Values{})
	if b, _ := os.ReadFile(e.srv.OS.Request); !strings.HasPrefix(string(b), "install ") {
		t.Fatalf("request %q", b)
	}
	if code, _ := e.post("/settings/system/format", url.Values{}); code != 404 {
		t.Fatalf("unknown op: %d", code)
	}
	e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}, "role": {"client"}})
	ion := e.as()
	ion.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	if code, _ := ion.post("/settings/system/reboot", url.Values{}); code != 403 {
		t.Fatalf("client: %d", code)
	}
}
