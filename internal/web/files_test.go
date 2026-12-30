package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The rename form is one dialog for the whole list: inside the table it was
// cut off when the folder had few files.
func TestRenameDialog(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	dir := filepath.Join(e.root, "shop.ro", "public_html", "shop.ro")
	os.WriteFile(filepath.Join(dir, `a "b".txt`), []byte("x"), 0o644)
	_, body := e.get("/sites/1/files?p=public_html/shop.ro")
	if strings.Count(body, `action="/sites/1/files/rename"`) != 1 || !strings.Contains(body, `<dialog id="fm-rename"`) {
		t.Fatal("no single rename dialog")
	}
	if !strings.Contains(body, `data-open="fm-rename" data-path="public_html/shop.ro/a &#34;b&#34;.txt" data-name="a &#34;b&#34;.txt"`) {
		t.Fatal("button does not name the file")
	}
	e.post("/sites/1/files/rename", url.Values{"dir": {"public_html/shop.ro"}, "path": {`public_html/shop.ro/a "b".txt`}, "name": {"c.txt"}})
	if _, err := os.Stat(filepath.Join(dir, "c.txt")); err != nil {
		t.Fatal(err)
	}
}
