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

	if _, body := e.get("/sites/1/files?p=" + sg + "/app-1.0"); strings.Count(body, `form="fm-move-form" aria-label="Selectează`) != 3 || !strings.Contains(body, `data-to="`+sg+`"`) {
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

// Every directory in the path is a link, the current one too.
func TestPathLinks(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	os.MkdirAll(filepath.Join(e.root, "shop.ro/private_html/din_public/a b&c"), 0o755)
	_, body := e.get("/sites/1/files?p=private_html/din_public/a+b%26c")
	for _, want := range []string{
		`<a href="/sites/1/files?p=private_html">private_html</a>`,
		`<a href="/sites/1/files?p=private_html%2fdin_public">din_public</a>`,
		`<a href="/sites/1/files?p=private_html%2fdin_public%2fa%20b%26c" aria-current="page">a b&amp;c</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s", want)
		}
	}
	if _, body := e.get("/sites/1/files"); strings.Contains(body, "aria-current=\"page\">.<") {
		t.Error("the root is a link to itself")
	}
}

func TestCopyFiles(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	site := filepath.Join(e.root, "shop.ro")
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(site, p))
		return string(b)
	}
	cp := func(to string, paths ...string) string {
		t.Helper()
		_, body := e.post("/sites/1/files/copy", url.Values{"dir": {"public_html"}, "to": {to}, "path": paths})
		return body
	}
	const d = "public_html/shop.ro"
	os.MkdirAll(filepath.Join(site, d, "app/public"), 0o755)
	os.MkdirAll(filepath.Join(site, d, "app/storage"), 0o755)
	os.MkdirAll(filepath.Join(site, d, "nou"), 0o755)
	os.WriteFile(filepath.Join(site, d, "app/index.php"), []byte("i"), 0o600)
	os.WriteFile(filepath.Join(site, d, "app/artisan"), []byte("a"), 0o755)
	os.WriteFile(filepath.Join(site, d, "app/storage/x"), []byte("x"), 0o644)
	os.Symlink(filepath.Join(site, d, "app/storage"), filepath.Join(site, d, "app/public/storage")) // as Laravel makes it
	os.Symlink("../../index.html", filepath.Join(site, d, "app/public/out"))
	e.post("/sites/1/files/save", url.Values{"path": {d + "/app/.env"}, "content": {"A=1"}})

	// Refused, with nothing copied.
	os.WriteFile(filepath.Join(site, d, "nou/index.php"), []byte("old"), 0o644)
	for _, c := range []struct{ to, path, want string }{
		{d + "/nou", d + "/app/index.php", "există deja: index.php"},
		{d + "/app/public", d + "/app", "în el însuși"},
		{"tmp", "public_html", "director principal"},
		{"private_html/din_public", d + "/app/artisan", "nu se poate copia în"},
		{"../..", d + "/app/artisan", "nu se poate copia în"},
		{d + "/nope", d + "/app/artisan", "nu există"},
		{d + "/app", d + "/app/.env", "fișier secret"},
	} {
		if body := cp(c.to, d+"/app/storage", c.path); !strings.Contains(body, c.want) {
			t.Errorf("%s -> %s: no %q", c.path, c.to, c.want)
		}
	}
	os.Remove(filepath.Join(site, d, "nou/index.php"))
	if m, _ := filepath.Glob(filepath.Join(site, d, "nou/*")); m != nil || read(d+"/app/storage-copie/x") != "" {
		t.Fatal("copied anyway", m)
	}

	// Into another public directory: the secret gets its own copy, still private.
	cp(d+"/nou", d+"/app")
	for p, want := range map[string]string{"index.php": "i", "artisan": "a", "storage/x": "x", "public/storage/x": "x", ".env": "A=1"} {
		if got := read(d + "/nou/app/" + p); got != want {
			t.Errorf("%s: %q", p, got)
		}
		if got := read(d + "/app/" + p); got != want {
			t.Errorf("original %s: %q", p, got)
		}
	}
	for p, want := range map[string]string{
		"public/storage": "../storage", "public/out": "../../../index.html",
		".env": "../../../../private_html/din_public/shop.ro/nou/app/.env",
	} {
		if got, _ := os.Readlink(filepath.Join(site, d, "nou/app", p)); got != want {
			t.Errorf("link %s: %q", p, got)
		}
	}
	if fi, _ := os.Stat(filepath.Join(site, d, "nou/app/artisan")); fi.Mode().Perm() != 0o775 {
		t.Error(fi.Mode())
	}
	if list, _ := e.srv.Store.SiteSecrets(1); len(list) != 2 {
		t.Fatalf("%+v", list)
	}
	os.WriteFile(filepath.Join(site, "private_html/din_public/shop.ro/nou/app/.env"), []byte("A=2"), 0o600)
	if read(d+"/app/.env") != "A=1" {
		t.Error("the copy's secret is the original's")
	}

	// Out of what is served: the file itself.
	cp("private_html", d+"/app/.env")
	if fi, err := os.Lstat(filepath.Join(site, "private_html/.env")); err != nil || !fi.Mode().IsRegular() || read("private_html/.env") != "A=1" {
		t.Fatal(err)
	}

	// Next to the original, twice.
	cp(d+"/app", d+"/app/index.php", d+"/app/storage")
	cp(d+"/app", d+"/app/index.php")
	if read(d+"/app/index-copie.php") != "i" || read(d+"/app/index-copie-2.php") != "i" || read(d+"/app/storage-copie/x") != "x" {
		t.Error("no copy next to the original")
	}
	if m, _ := filepath.Glob(filepath.Join(site, "tmp/copiere-*")); m != nil {
		t.Error(m)
	}
}

func TestDeleteMany(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	site := filepath.Join(e.root, "shop.ro")
	del := func(paths ...string) string {
		t.Helper()
		_, body := e.post("/sites/1/files/delete-many", url.Values{"dir": {"public_html/shop.ro"}, "path": paths})
		return body
	}
	const d = "public_html/shop.ro"
	there := func(p string) bool { _, err := os.Lstat(filepath.Join(site, p)); return err == nil }
	os.MkdirAll(filepath.Join(site, d, "a/b"), 0o755)
	os.WriteFile(filepath.Join(site, d, "a/b/x"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(site, d, "y"), []byte("y"), 0o644)
	os.WriteFile(filepath.Join(site, d, "z"), []byte("z"), 0o644)
	e.post("/sites/1/files/save", url.Values{"path": {d + "/a/.env"}, "content": {"A=1"}})
	for p, want := range map[string]string{
		"tmp": "director principal", "public_html": "director principal", d: "folderul unui domeniu",
		"private_html/din_public": "fișierele secrete", d + "/nope": "nu am șters nimic", "../../etc/x": "nu am șters nimic",
	} {
		if body := del(d+"/a", d+"/y", p); !strings.Contains(body, want) {
			t.Errorf("%s: no %q", p, want)
		}
	}
	if !there(d+"/a/b/x") || !there(d+"/y") {
		t.Fatal("deleted anyway")
	}
	if body := del(d+"/a", d+"/y"); !strings.Contains(body, "Șterse: 2; 1 fișier(e) secrete") {
		t.Error("no message")
	}
	if there(d+"/a") || there(d+"/y") || !there(d+"/z") {
		t.Error("wrong files deleted")
	}
	if m, _ := filepath.Glob(filepath.Join(site, "tmp/golire-*")); m != nil {
		t.Error(m)
	}
}

func TestArchiveFiles(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	site := filepath.Join(e.root, "shop.ro")
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(site, p))
		return string(b)
	}
	const d = "public_html/shop.ro"
	write := func(p, s string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(filepath.Join(site, p)), 0o755)
		if err := os.WriteFile(filepath.Join(site, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pack := func(to, name, format string, paths ...string) string {
		t.Helper()
		_, body := e.post("/sites/1/files/archive", url.Values{"dir": {d}, "to": {to}, "name": {name}, "format": {format}, "path": paths})
		return body
	}
	unpack := func(p, to, replace string) string {
		t.Helper()
		_, body := e.post("/sites/1/files/unpack", url.Values{"dir": {d}, "to": {to}, "path": {p}, "replace": {replace}})
		return body
	}
	write(d+"/app/index.php", "i")
	write(d+"/app/inc/șir nou.txt", "s")
	os.Symlink("index.php", filepath.Join(site, d, "app/link"))
	e.post("/sites/1/files/save", url.Values{"path": {d + "/app/.env"}, "content": {"A=1"}})

	for _, format := range []string{"zip", "tar.gz"} {
		a := "private_html/app." + format
		if body := pack("private_html", "app", format, d+"/app"); !strings.Contains(body, "Arhivă creată: "+a) {
			t.Fatal(format, "not made")
		}
		to := "private_html/" + format // made by unpacking
		unpack(a, to, "")
		if read(to+"/app/index.php") != "i" || read(to+"/app/inc/șir nou.txt") != "s" || read(to+"/app/.env") != "A=1" {
			t.Error(format, "not unpacked")
		}
	}
	if body := pack("private_html", "app.zip", "zip", d+"/app"); !strings.Contains(body, "există deja: app.zip") {
		t.Error("archive replaced")
	}
	if body := pack(d, "x", "zip", "private_html"); !strings.Contains(body, "e privat") {
		t.Error("private files in a public archive")
	}
	if body := pack("private_html", "../x", "zip", d+"/app"); !strings.Contains(body, "nume de arhivă invalid") {
		t.Error("bad name accepted")
	}
	// The whole public_html, without the secret, in a public place.
	if body := pack(d, "tot", "zip", "public_html"); !strings.Contains(body, "fără 1 fișier(e) secrete") {
		t.Error("no note about the secret")
	}
	unpack(d+"/tot.zip", "tmp/tot", "")
	if read("tmp/tot/public_html/shop.ro/app/index.php") != "i" || read("tmp/tot/public_html/shop.ro/app/.env") != "" {
		t.Error("wrong public archive")
	}

	// Over what exists: refused whole, or joined.
	write(d+"/app/index.php", "new")
	write(d+"/app/mine.txt", "m")
	os.Remove(filepath.Join(site, d, "app/inc/șir nou.txt"))
	if body := unpack("private_html/app.zip", d, ""); !strings.Contains(body, "există deja: ") || !strings.Contains(body, "app/index.php") {
		t.Error("no conflict")
	}
	if read(d+"/app/index.php") != "new" || read(d+"/app/inc/șir nou.txt") != "" {
		t.Fatal("unpacked anyway")
	}
	unpack("private_html/app.zip", d, "1")
	if read(d+"/app/index.php") != "i" || read(d+"/app/inc/șir nou.txt") != "s" || read(d+"/app/mine.txt") != "m" || read(d+"/app/.env") != "A=1" {
		t.Error("not joined")
	}
	if fi, err := os.Lstat(filepath.Join(site, d, "app/.env")); err != nil || fi.Mode().IsRegular() {
		t.Error("the unpacked secret stayed public")
	}
	// A directory where the archive has a file: nothing changes.
	os.Remove(filepath.Join(site, d, "app/index.php"))
	write(d+"/app/index.php/x", "x")
	if body := unpack("private_html/app.zip", d, "1"); !strings.Contains(body, "e un director") || read(d+"/app/index.php/x") != "x" {
		t.Error("directory replaced")
	}
	write(d+"/bad.zip", "no zip")
	if body := unpack(d+"/bad.zip", d+"/bad", ""); !strings.Contains(body, "nu am dezarhivat nimic") {
		t.Error("bad archive accepted")
	}
	if body := unpack("private_html/app.zip", "logs", ""); !strings.Contains(body, "nu se poate dezarhiva în") {
		t.Error("unpacked in logs")
	}
	if m, _ := filepath.Glob(filepath.Join(site, "tmp/copiere-*")); m != nil {
		t.Error(m)
	}
}
