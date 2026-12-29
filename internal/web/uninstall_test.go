package web

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/uninstall"
)

func TestUninstall(t *testing.T) {
	e := newEnv(t)
	d := t.TempDir()
	e.srv.Uninstall = uninstall.NewPaths(d, d)
	e.login()
	if _, b := e.get("/settings"); strings.Contains(b, `id="uninstall"`) {
		t.Fatal("offered without root's half")
	}
	if c, _ := e.get("/settings/uninstall"); c != 404 {
		t.Fatalf("without root's half: %d", c)
	}
	os.MkdirAll(e.srv.Uninstall.Spool, 0o700)

	// Root's half, as hpanel-uninstall-request.path runs it.
	var mail string
	started := 0
	g := &uninstall.Guard{Paths: e.srv.Uninstall, Gid: -1, Host: "panel.host.ro", Email: "root@host.ro",
		Send:  func(_, _, body string) error { mail = body; return nil },
		Start: func(bool) error { started++; return nil }}
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				if ents, _ := os.ReadDir(g.Paths.Spool); len(ents) > 0 {
					g.Apply()
				}
			}
		}
	}()
	defer func() { close(stop); <-done }()

	if _, b := e.get("/settings"); !strings.Contains(b, `id="uninstall"`) {
		t.Fatal("not offered")
	}
	const pw = "correct horse battery"
	if _, b := e.post("/settings/uninstall/code", url.Values{"host": {"altul.ro"}, "password": {pw}}); !strings.Contains(b, "scrie exact adresa") {
		t.Fatal("wrong address accepted")
	}
	if _, b := e.post("/settings/uninstall/code", url.Values{"host": {"panel.host.ro"}, "password": {"gresita-123"}}); !strings.Contains(b, "confirmarea nu e corectă") {
		t.Fatal("wrong password accepted")
	}
	// With 2FA on, the password is not enough.
	u, _ := e.srv.Store.UserByName("admin")
	e.srv.Store.SetTOTPPending(u.ID, "JBSWY3DPEHPK3PXP")
	e.srv.Store.EnableTOTP(u.ID, 1, "")
	if _, b := e.post("/settings/uninstall/code", url.Values{"host": {"panel.host.ro"}, "password": {pw}}); !strings.Contains(b, "confirmarea nu e corectă") {
		t.Fatal("2FA skipped")
	}
	e.srv.Store.DisableTOTP(u.ID)
	if mail != "" {
		t.Fatal("mail sent without confirmation")
	}
	_, b := e.post("/settings/uninstall/code", url.Values{"host": {"panel.host.ro"}, "password": {pw}, "keep_backups": {"1"}})
	if !strings.Contains(b, "Codul a fost trimis pe root@host.ro") || !strings.Contains(b, `action="/settings/uninstall/confirm"`) {
		t.Fatal("no code step")
	}
	code := regexp.MustCompile(`(?m)^[0-9]{8}$`).FindString(mail)
	if _, b := e.post("/settings/uninstall/confirm", url.Values{"code": {"abc"}}); !strings.Contains(b, "8 cifre") || started != 0 {
		t.Fatal("bad code accepted")
	}
	if c, _ := e.post("/settings/uninstall/now", url.Values{}); c != 404 {
		t.Fatalf("unknown op: %d", c)
	}

	e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}, "role": {"client"}})
	ion := e.as()
	ion.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	if c, _ := ion.post("/settings/uninstall/confirm", url.Values{"code": {code}}); c != 403 || started != 0 {
		t.Fatalf("client: %d", c)
	}

	if _, b := e.post("/settings/uninstall/confirm", url.Values{"code": {code[:4] + " " + code[4:]}}); !strings.Contains(b, "Ștergerea a pornit") || started != 1 {
		t.Fatalf("not started (%d)", started)
	}
	if ents, _ := filepath.Glob(filepath.Join(d, "run", ".uninstall-*")); len(ents) != 0 {
		t.Fatal("temporary files left")
	}
}
