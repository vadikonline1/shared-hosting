package web

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func (e *env) put(p, body string) {
	e.t.Helper()
	p = filepath.Join(e.root, p)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) newDB(site int64, suffix, host string) *store.Database {
	e.t.Helper()
	d, _, err := e.srv.Sites.CreateDatabase(context.Background(), site, suffix)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.srv.Store.SetDatabaseHost(d.ID, host); err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *env) dbNames(site int64) string {
	l, _ := e.srv.Store.Databases(site)
	var out []string
	for _, d := range l {
		out = append(out, d.Name)
	}
	return strings.Join(out, " ")
}

func TestEmptyDomain(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"edoc.md"}, "kind": {"php"}})
	e.post("/sites/subdomain", url.Values{"name": {"blog"}, "parent": {"edoc.md"}})
	main := e.newDB(1, "wp", "edoc.md")
	blog := e.newDB(1, "wp2", "")  // found in the subdomain's .env
	other := e.newDB(1, "x", "")   // nobody knows whose
	both := e.newDB(1, "both", "") // in both configurations
	e.put("edoc.md/public_html/edoc.md/wp-config.php", "define('DB_NAME', 'edoc_md_wp'); // edoc_md_both")
	e.put("edoc.md/public_html/edoc.md/wp-content/a/b.txt", "x")
	e.put("edoc.md/public_html/blog.edoc.md/.env", "DB_DATABASE=edoc_md_wp2\nOLD=edoc_md_both\n")
	e.srv.Sites.SweepSecretsLogged(1) // .env goes to private_html
	if e.read("edoc.md/private_html/din_public/blog.edoc.md/.env") == "" {
		t.Fatal("the secret was not moved")
	}
	e.srv.Store.SetSiteCMS(1, "wordpress", "ok")

	_, body := e.get("/sites/1")
	dialog := func(id string) string {
		_, d, _ := strings.Cut(body, `<dialog id="empty-`+id+`"`)
		d, _, _ = strings.Cut(d, "</dialog>")
		return d
	}
	box := func(d *store.Database, on bool) string {
		s := `name="db" value="` + strconv.FormatInt(d.ID, 10) + `"`
		if on {
			s += " checked"
		}
		return s + ">"
	}
	d0, d1 := dialog("0"), dialog("1")
	if !strings.Contains(d0, box(main, true)) || !strings.Contains(d0, box(other, false)) || !strings.Contains(d0, box(both, false)) || strings.Contains(d0, "wp2") {
		t.Fatalf("main domain:\n%s", d0)
	}
	if !strings.Contains(d1, box(blog, true)) || strings.Contains(d1, "edoc_md_wp<") || !strings.Contains(d1, "o folosește și edoc.md") {
		t.Fatalf("subdomain:\n%s", d1)
	}

	ids := func(l ...*store.Database) (out []string) {
		for _, d := range l {
			out = append(out, strconv.FormatInt(d.ID, 10))
		}
		return
	}
	untouched := func(why string) {
		t.Helper()
		if e.dbNames(1) != "edoc_md_both edoc_md_wp edoc_md_wp2 edoc_md_x" || e.read("edoc.md/public_html/edoc.md/wp-config.php") == "" ||
			e.read("edoc.md/public_html/blog.edoc.md/.env") == "" {
			t.Fatal(why)
		}
	}
	// Without the name, with another domain's database, with an unknown one.
	for _, v := range []url.Values{
		{"db": ids(blog)},
		{"confirm": {"edoc.md"}, "db": ids(blog)},
		{"confirm": {"blog.edoc.md"}, "db": ids(blog, main)},
		{"confirm": {"blog.edoc.md"}, "db": {"99"}},
	} {
		e.post("/sites/1/hosts/1/empty", v)
		untouched("emptied with " + v.Encode())
	}
	if code, _ := e.post("/sites/1/hosts/9/empty", url.Values{"confirm": {"edoc.md"}}); code != 404 {
		t.Fatal(code)
	}

	// The subdomain: the main domain keeps everything.
	_, body = e.post("/sites/1/hosts/1/empty", url.Values{"confirm": {"Blog.edoc.md "}, "db": ids(blog)})
	if !strings.Contains(body, "blog.edoc.md a fost golit") || !strings.Contains(body, "baza de date edoc_md_wp2") {
		t.Fatal("no message")
	}
	if e.dbNames(1) != "edoc_md_both edoc_md_wp edoc_md_x" || e.read("edoc.md/public_html/edoc.md/wp-content/a/b.txt") == "" {
		t.Fatal("wrong things deleted: " + e.dbNames(1))
	}
	if _, err := os.Lstat(filepath.Join(e.root, "edoc.md/public_html/blog.edoc.md/.env")); err == nil || e.read("edoc.md/private_html/din_public/blog.edoc.md/.env") != "" {
		t.Fatal(".env left behind")
	}
	if l, _ := e.srv.Store.SiteSecrets(1); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
	if !strings.Contains(e.read("edoc.md/public_html/blog.edoc.md/index.html"), "blog.edoc.md") || e.conff("vhosts/site_edoc_md-h1.conf") == "" {
		t.Fatal("the subdomain is no longer served")
	}
	if ents, _ := os.ReadDir(filepath.Join(e.root, "edoc.md/tmp")); len(ents) != 0 {
		t.Fatalf("left in tmp: %v", ents)
	}
	if s, _ := e.srv.Store.Site(1); s.CMS != "wordpress" {
		t.Fatal("the main domain is no longer WordPress")
	}

	// The main domain.
	e.post("/sites/1/hosts/0/empty", url.Values{"confirm": {"edoc.md"}, "db": ids(main, both)})
	if s, _ := e.srv.Store.Site(1); s.CMS != "" || e.dbNames(1) != "edoc_md_x" || e.read("edoc.md/public_html/edoc.md/wp-config.php") != "" {
		t.Fatalf("%+v %s", s, e.dbNames(1))
	}

	// A client only on their own sites.
	hash, _ := auth.HashPassword("client password 1")
	e.srv.Store.CreateUser("ion", hash, store.RoleClient)
	c := e.as()
	c.post("/login", url.Values{"username": {"ion"}, "password": {"client password 1"}})
	e.put("edoc.md/public_html/edoc.md/keep.txt", "x")
	c.post("/sites/1/hosts/0/empty", url.Values{"confirm": {"edoc.md"}})
	if e.read("edoc.md/public_html/edoc.md/keep.txt") == "" {
		t.Fatal("emptied by someone else")
	}
}

// An older site has the other domains' directories inside its own.
func TestEmptyOldLayout(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"vechi.md"}, "kind": {"php"}})
	e.oldSite(1, "vechi.md", "index.php", "<?php")
	e.post("/sites/subdomain", url.Values{"name": {"a"}, "parent": {"vechi.md"}})
	e.put("vechi.md/public_html/a.vechi.md/page.html", "x")
	e.put("vechi.md/public_html/a.vechi.md/.env", "A=1")
	e.put("vechi.md/public_html/.env", "B=1")
	e.srv.Sites.SweepSecretsLogged(1)
	_, body := e.post("/sites/1/hosts/0/empty", url.Values{"confirm": {"vechi.md"}})
	if !strings.Contains(body, "vechi.md a fost golit") {
		t.Fatal("not emptied")
	}
	if e.read("vechi.md/public_html/index.php") != "" || e.read("vechi.md/private_html/din_public/.env") != "" || e.read("vechi.md/public_html/index.html") == "" {
		t.Fatal("the main domain still has files")
	}
	if e.read("vechi.md/public_html/a.vechi.md/page.html") == "" || e.read("vechi.md/public_html/a.vechi.md/.env") != "A=1" {
		t.Fatal("the subdomain lost files")
	}
}

// A database that can't be deleted: the files come back.
func TestEmptyDatabaseFails(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"edoc.md"}, "kind": {"php"}})
	d := e.newDB(1, "wp", "")
	e.put("edoc.md/public_html/edoc.md/wp-config.php", "x")
	if _, body := e.get("/sites/1"); !strings.Contains(body, `name="db" value="1" checked`) {
		t.Fatal("the only domain's database is not chosen")
	}
	db := e.srv.Sites.DB
	e.srv.Sites.DB = nil
	_, body := e.post("/sites/1/hosts/0/empty", url.Values{"confirm": {"edoc.md"}, "db": {"1"}})
	if !strings.Contains(body, "nu am șters nimic") || e.read("edoc.md/public_html/edoc.md/wp-config.php") != "x" || e.dbNames(1) != d.Name {
		t.Fatal("half emptied")
	}
	e.srv.Sites.DB = db

	// Applications keep their files elsewhere.
	e.post("/sites", url.Values{"domain": {"p.md"}, "kind": {"proxy"}, "upstream": {"127.0.0.1:3000"}})
	if _, body := e.get("/sites/2"); strings.Contains(body, `id="empty-0"`) {
		t.Fatal("offered for an application")
	}
	if _, body := e.post("/sites/2/hosts/0/empty", url.Values{"confirm": {"p.md"}}); !strings.Contains(body, "servit de aplicație") {
		t.Fatal("application emptied")
	}
}
