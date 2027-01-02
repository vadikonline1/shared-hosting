package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestAutoUpdateCard(t *testing.T) {
	e := newEnv(t)
	d := t.TempDir()
	e.srv.UpdateStatus = filepath.Join(d, "update-status")
	e.srv.UpdateTrigger = filepath.Join(d, "update-trigger")
	os.WriteFile(e.srv.UpdateStatus, []byte("result=rolled_back\ncommit=abc123def456\nchecked=2026-12-15T16:00:00+02:00\nmessage=actualizarea a eșuat\n"), 0o640)
	e.login()
	_, body := e.get("/settings")
	if !strings.Contains(body, "abc123def456") || !strings.Contains(body, "revenit") || !strings.Contains(body, "Verifică acum") {
		t.Fatal("update status not shown")
	}
	os.WriteFile(e.srv.UpdateStatus, []byte("result=ok\ncommit=abc123def456\nnumber=287\nmessage=la zi\n"), 0o640)
	if _, body := e.get("/settings"); !strings.Contains(body, `title="commit abc123def456">287<`) {
		t.Fatal("version number not shown")
	}
	if code, _ := e.post("/settings/update", url.Values{}); code != 200 {
		t.Fatalf("check update: %d", code)
	}
	if b, err := os.ReadFile(e.srv.UpdateTrigger); err != nil || len(b) == 0 {
		t.Fatal("trigger not written")
	}
}

func TestUpdateHook(t *testing.T) {
	e := newEnv(t)
	d := t.TempDir()
	trigger := filepath.Join(d, "update-trigger")
	e.srv.UpdateTrigger = trigger
	call := func(path, typ, body string) int {
		t.Helper()
		res, err := http.Post(e.url+path, typ, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	asked := func() bool {
		_, err := os.Stat(trigger)
		os.Remove(trigger)
		return err == nil
	}
	// Before the address exists, nothing is accepted.
	if c := call("/hooks/update/x", "application/json", `{}`); c != 404 || asked() {
		t.Fatalf("without a secret: %d", c)
	}
	e.login()
	_, body := e.get("/settings")
	hook := regexp.MustCompile(`/hooks/update/[A-Za-z0-9_-]{32}`).FindString(body)
	if hook == "" || !strings.Contains(body, "niciunul încă") {
		t.Fatal("webhook not shown")
	}
	if _, body = e.get("/settings"); !strings.Contains(body, hook) {
		t.Fatal("address changed")
	}
	const js, form = "application/json", "application/x-www-form-urlencoded"
	main, other := `{"ref":"refs/heads/main"}`, `{"ref":"refs/heads/claude/x"}`
	for _, c := range []struct {
		name, path, typ, body string
		code                  int
		asks                  bool
	}{
		{"wrong secret", hook + "x", js, main, 404, false},
		{"push to main", hook, js, main, 202, true},
		{"push to main, form", hook, form, url.Values{"payload": {main}}.Encode(), 202, true},
		{"other branch", hook, js, other, 200, false},
		{"other branch, form", hook, form, url.Values{"payload": {other}}.Encode(), 200, false},
		{"ping", hook, js, `{"zen":"x"}`, 202, true},
		{"no body", hook, js, "", 202, true},
	} {
		if got := call(c.path, c.typ, c.body); got != c.code {
			t.Errorf("%s: %d, want %d", c.name, got, c.code)
		}
		if got := asked(); got != c.asks {
			t.Errorf("%s: check asked %v", c.name, got)
		}
	}
	if _, body = e.get("/settings"); strings.Contains(body, "niciunul încă") {
		t.Fatal("last call not shown")
	}
	e.srv.UpdateTrigger = ""
	if c := call(hook, js, main); c != 404 {
		t.Fatalf("updates off: %d", c)
	}
}
