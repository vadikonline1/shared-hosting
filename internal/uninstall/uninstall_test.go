package uninstall

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type rig struct {
	*Guard
	now     time.Time
	mail    string
	to      string
	mailErr error
	started []bool
}

func newRig(t *testing.T) *rig {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "run", "uninstall"), 0o700)
	r := &rig{now: time.Now()}
	r.Guard = &Guard{Paths: NewPaths(d, d), Gid: -1, Host: "panel.x.ro", Email: "eu@x.ro",
		Send: func(to, _, body string) error {
			if r.mailErr == nil {
				r.to, r.mail = to, body
			}
			return r.mailErr
		},
		Start: func(keep bool) error { r.started = append(r.started, keep); return nil },
		Now:   func() time.Time { return r.now }}
	return r
}

func (r *rig) code(t *testing.T) string {
	m := regexp.MustCompile(`(?m)^[0-9]{8}$`).FindString(r.mail)
	if m == "" {
		t.Fatalf("no code in %q", r.mail)
	}
	return m
}

func (r *rig) ask(t *testing.T, q Request) State {
	t.Helper()
	if err := r.Paths.Submit(q); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(); err != nil {
		t.Fatal(err)
	}
	st := r.Paths.ReadState()
	if st.Request != q.ID {
		t.Fatalf("not answered: %+v", st)
	}
	return st
}

func other(code string) string {
	if code[0] == '9' {
		return "0" + code[1:]
	}
	return string(code[0]+1) + code[1:]
}

func TestRemovalNeedsTheMailedCode(t *testing.T) {
	r := newRig(t)
	if st := r.ask(t, Request{ID: "request-0", Op: OpConfirm, Code: "12345678"}); st.Error == "" || len(r.started) != 0 {
		t.Fatalf("started without a code: %+v", st)
	}
	st := r.ask(t, Request{ID: "request-1", Op: OpCode, KeepBackups: true, User: "admin", IP: "1.2.3.4"})
	if st.Error != "" || !st.Waiting(r.now) || r.to != "eu@x.ro" || !strings.Contains(r.mail, "1.2.3.4") || !strings.Contains(r.mail, "rămân în /var/backups") {
		t.Fatalf("%+v %q", st, r.mail)
	}
	code := r.code(t)
	for _, p := range []string{r.Paths.State, r.Paths.Secret} {
		if b, _ := os.ReadFile(p); strings.Contains(string(b), code) {
			t.Fatalf("%s holds the code", p)
		}
	}
	if fi, _ := os.Stat(r.Paths.Secret); fi.Mode().Perm() != 0o600 {
		t.Fatalf("secret is %v", fi.Mode())
	}
	if st = r.ask(t, Request{ID: "request-2", Op: OpConfirm, Code: other(code)}); !strings.Contains(st.Error, "mai ai 4") {
		t.Fatalf("%+v", st)
	}
	if st = r.ask(t, Request{ID: "request-3", Op: OpConfirm, Code: code}); st.Error != "" || !st.Started {
		t.Fatalf("%+v", st)
	}
	if len(r.started) != 1 || !r.started[0] {
		t.Fatalf("started %v, want once, keeping the backups", r.started)
	}
	if _, err := r.Check(code); err == nil {
		t.Fatal("code used twice")
	}
	if ents, _ := os.ReadDir(r.Paths.Spool); len(ents) != 0 {
		t.Fatal("spool not emptied")
	}
}

func TestCodeLimits(t *testing.T) {
	r := newRig(t)
	if _, err := r.SendCode(false, "test"); err != nil {
		t.Fatal(err)
	}
	code := r.code(t)
	if _, err := r.SendCode(false, "test"); err == nil {
		t.Fatal("second code within a minute")
	}
	for range MaxTries {
		if _, err := r.Check(other(code)); err == nil {
			t.Fatal("wrong code accepted")
		}
	}
	if _, err := r.Check(code); err == nil {
		t.Fatal("accepted after too many tries")
	}
	r.now = r.now.Add(Resend)
	if _, err := r.SendCode(false, "test"); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(CodeTTL)
	if _, err := r.Check(r.code(t)); err == nil {
		t.Fatal("expired code accepted")
	}
	// A mail that fails leaves no code and can be tried again at once.
	r.mailErr = errors.New("refuzat")
	if st := r.ask(t, Request{ID: "request-1", Op: OpCode}); !strings.Contains(st.Error, "refuzat") || st.Waiting(r.now) {
		t.Fatalf("%+v", st)
	}
	r.mailErr = nil
	if st := r.ask(t, Request{ID: "request-2", Op: OpCode}); st.Error != "" {
		t.Fatalf("%+v", st)
	}
	r.Email = ""
	r.now = r.now.Add(Resend)
	if _, err := r.SendCode(false, "test"); err == nil {
		t.Fatal("no address, no code")
	}
}

func TestBadRequests(t *testing.T) {
	r := newRig(t)
	for _, q := range []Request{{ID: "../../etc/x", Op: OpCode}, {ID: "request-1", Op: "now"}, {ID: "request-1", Op: OpConfirm, Code: "1"}, {ID: "request-1", Op: OpCode, IP: "a\nb"}} {
		if r.Paths.Submit(q) == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
	// Written around Submit, as a compromised panel would.
	target := filepath.Join(t.TempDir(), "x")
	os.WriteFile(target, []byte(`{"id":"request-9","op":"code"}`), 0o600)
	os.Symlink(target, filepath.Join(r.Paths.Spool, "a.json"))
	os.Mkdir(filepath.Join(r.Paths.Spool, "dir"), 0o700)
	os.WriteFile(filepath.Join(r.Paths.Spool, "b.json"), []byte(`{"id":"request-8","op":"code","user":"x\nCod: 1"}`), 0o600)
	if err := r.Apply(); err != nil {
		t.Fatal(err)
	}
	if r.mail != "" || r.Paths.ReadState().Error == "" {
		t.Fatalf("mail %q, state %+v", r.mail, r.Paths.ReadState())
	}
	if ents, _ := os.ReadDir(r.Paths.Spool); len(ents) != 0 {
		t.Fatal("spool not emptied")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("link followed")
	}
}
