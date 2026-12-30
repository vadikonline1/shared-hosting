package web

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWordPressImport(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"html.ro"}, "kind": {"static"}})
	if _, body := e.get("/sites/1/backups"); strings.Contains(body, "Importă un site WordPress") {
		t.Fatal("offered without MariaDB")
	}
	e.srv.Sites.SiteDB = func(string, string, string) (*sql.DB, error) { return nil, errors.New("fără server") }
	if _, body := e.get("/sites/2/backups"); strings.Contains(body, "Importă un site WordPress") {
		t.Fatal("offered for a static site")
	}

	root := filepath.Join(e.root, "shop.ro")
	os.MkdirAll(filepath.Join(root, "backup"), 0o770)
	for _, f := range []string{"utilitati.md.tar.gz", "utilitati_md.sql.gz", "alone.md.zip", "shop.ro-20261230-120000.tar.gz"} {
		if err := os.WriteFile(filepath.Join(root, "backup", f), []byte("not an archive"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	_, body := e.get("/sites/1/backups")
	for _, want := range []string{`name="archive" value="backup/utilitati.md.tar.gz"`, "<code>backup/utilitati_md.sql.gz</code>", "backup/alone.md.zip", "alege fișierul SQL"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(body, `value="backup/shop.ro-2026`) {
		t.Error("the panel's own copy is offered")
	}
	for _, a := range []string{"../html.ro/backup/x.tar.gz", "public_html/x.tar.gz", ""} {
		if _, body := e.post("/sites/1/backups/wordpress", url.Values{"archive": {a}, "host": {"shop.ro"}}); !strings.Contains(body, "arhiva nu e în backup/") {
			t.Errorf("%q accepted", a)
		}
	}
	if _, body := e.post("/sites/1/backups/wordpress", url.Values{"archive": {"backup/alone.md.zip"}, "host": {"shop.ro"}}); !strings.Contains(body, "alone_md.sql.gz") {
		t.Error("started without a dump")
	}

	// Where it goes: one of this site's domains, or a new subdomain of them.
	if _, body := e.get("/sites/1/backups"); !strings.Contains(body, `<option value="shop.ro" selected>`) || !strings.Contains(body, `name="sub" value="utilitati"`) {
		t.Error("the only domain and the subdomain's name are not offered")
	}
	e.post("/sites/subdomain", url.Values{"name": {"blog"}, "parent": {"shop.ro"}})
	if _, body := e.get("/sites/1/backups"); !strings.Contains(body, `<option value="blog.shop.ro" >`) || strings.Contains(body, `<option value="shop.ro" selected>`) {
		t.Error("with a subdomain the user must choose")
	}
	imp := func(v url.Values) string {
		v.Set("archive", "backup/utilitati.md.tar.gz")
		_, body := e.post("/sites/1/backups/wordpress", v)
		return body
	}
	for _, x := range []struct {
		v    url.Values
		want string
	}{
		{url.Values{}, "alege domeniul în care se importă"},
		{url.Values{"host": {"html.ro"}}, "alege domeniul în care se importă"},
		{url.Values{"kind": {"new"}, "sub": {"x"}, "parent": {"html.ro"}}, "alege domeniul pentru care creezi subdomeniul"},
		{url.Values{"kind": {"new"}, "sub": {"blog"}, "parent": {"shop.ro"}}, "blog.shop.ro este deja folosit"},
		{url.Values{"kind": {"new"}, "sub": {"../x"}, "parent": {"shop.ro"}}, "domeniu invalid"},
	} {
		if body := imp(x.v); !strings.Contains(body, x.want) || strings.Contains(body, "Importul a pornit") {
			t.Errorf("%v: no %q", x.v, x.want)
		}
	}

	// A bad archive: the live site stays and no database is made.
	live := filepath.Join(root, "public_html", "shop.ro", "index.html")
	before, _ := os.ReadFile(live)
	if body := imp(url.Values{"kind": {"new"}, "sub": {"nou"}, "parent": {"shop.ro"}}); !strings.Contains(body, "Importul a pornit în nou.shop.ro") {
		t.Fatal(body)
	}
	for i := 0; ; i++ {
		if _, st := e.get("/sites/1/backups/wordpress"); strings.Contains(st, `"running":false`) {
			break
		}
		if i > 200 {
			t.Fatal("the import does not end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, body := e.get("/sites/1/backups"); !strings.Contains(body, "a eșuat: dezarhivarea backup/utilitati.md.tar.gz") {
		t.Error("the error is not shown")
	}
	if hosts, _ := e.srv.Store.SiteHosts(1); len(hosts) != 1 {
		t.Errorf("a failed import left a subdomain: %v", hosts)
	}
	if after, _ := os.ReadFile(live); string(after) != string(before) || len(e.db.created) != 0 {
		t.Errorf("site changed, databases %v", e.db.created)
	}
}
