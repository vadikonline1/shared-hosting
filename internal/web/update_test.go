package web

import (
	"net/url"
	"os"
	"path/filepath"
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
