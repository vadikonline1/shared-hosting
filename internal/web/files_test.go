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

func TestMoveFiles(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	e.post("/sites/subdomain", url.Values{"name": {"sg"}, "parent": {"shop.ro"}})
	site := filepath.Join(e.root, "shop.ro")
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(site, p))
		return string(b)
	}
	move := func(to string, paths ...string) string {
		t.Helper()
		_, body := e.post("/sites/1/files/move", url.Values{"dir": {"public_html"}, "to": {to}, "path": paths})
		return body
	}
	const sg = "public_html/sg.shop.ro"
	os.MkdirAll(filepath.Join(site, sg, "app-1.0/public"), 0o755)
	os.WriteFile(filepath.Join(site, sg, "app-1.0/artisan"), []byte("a"), 0o644)
	os.WriteFile(filepath.Join(site, sg, "app-1.0/public/index.php"), []byte("i"), 0o644)
	e.post("/sites/1/files/save", url.Values{"path": {sg + "/app-1.0/.env"}, "content": {"A=1"}})

	if _, body := e.get("/sites/1/files?p=" + sg + "/app-1.0"); strings.Count(body, `form="fm-move-form"`) != 3 || !strings.Contains(body, `name="to" value="`+sg+`"`) {
		t.Fatal("no selection")
	}
	if _, body := e.get("/sites/1/files/dirs?p=" + sg); !strings.Contains(body, `"ok":true,"dirs":["app-1.0"]`) {
		t.Fatal(body)
	}

	// Refused, with nothing moved.
	os.WriteFile(filepath.Join(site, sg, "artisan"), []byte("old"), 0o644)
	for _, c := range []struct {
		to, path, want string
	}{
		{sg, sg + "/app-1.0/artisan", "există deja: artisan"},
		{sg + "/app-1.0/public", sg + "/app-1.0", "în el însuși"},
		{"tmp", sg, "folderul unui domeniu"},
		{"tmp", "public_html", "director principal"},
		{"tmp", "private_html/din_public/sg.shop.ro/app-1.0/.env", "fișierele secrete"},
		{"private_html/din_public", sg + "/artisan", "nu se poate muta în"},
		{"../..", sg + "/artisan", "nu se poate muta în"},
		{sg + "/nope", sg + "/artisan", "nu există"},
	} {
		if body := move(c.to, sg+"/app-1.0/public", c.path); !strings.Contains(body, c.want) {
			t.Errorf("%s -> %s: no %q", c.path, c.to, c.want)
		}
	}
	if read(sg+"/app-1.0/public/index.php") != "i" || read(sg+"/artisan") != "old" {
		t.Fatal("moved anyway")
	}

	// The project goes one directory up, with its secret.
	os.Remove(filepath.Join(site, sg, "artisan"))
	move(sg, sg+"/app-1.0/artisan", sg+"/app-1.0/public", sg+"/app-1.0/.env")
	if read(sg+"/artisan") != "a" || read(sg+"/public/index.php") != "i" || read(sg+"/.env") != "A=1" || read("private_html/din_public/sg.shop.ro/.env") != "A=1" {
		t.Fatal("not moved")
	}
	if list, _ := e.srv.Store.SiteSecrets(1); len(list) != 1 || list[0].Path != "sg.shop.ro/.env" {
		t.Fatalf("%+v", list)
	}

	// Out of what is served: the file itself, not a link to nowhere.
	move("private_html", sg+"/.env")
	fi, err := os.Lstat(filepath.Join(site, "private_html/.env"))
	if err != nil || !fi.Mode().IsRegular() || read("private_html/.env") != "A=1" {
		t.Fatal(err)
	}
	if list, _ := e.srv.Store.SiteSecrets(1); len(list) != 0 {
		t.Fatalf("%+v", list)
	}
	if m, _ := filepath.Glob(filepath.Join(site, "private_html/*link*")); m != nil {
		t.Fatal(m)
	}
}
