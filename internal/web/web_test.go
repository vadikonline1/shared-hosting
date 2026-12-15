package web

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type fakeDB struct{ created, dropped []string }

func (f *fakeDB) Create(_ context.Context, name, _, _ string) error {
	f.created = append(f.created, name)
	return nil
}
func (f *fakeDB) Drop(_ context.Context, name, _ string) error {
	f.dropped = append(f.dropped, name)
	return nil
}

type fakeSSL struct{ domains []string }

func (f *fakeSSL) Issue(_ context.Context, d []string, cert, key string) error {
	f.domains = d
	os.MkdirAll(filepath.Dir(cert), 0o700)
	os.WriteFile(cert, []byte("c"), 0o600)
	return os.WriteFile(key, []byte("k"), 0o600)
}

type env struct {
	t    *testing.T
	c    *http.Client
	url  string
	root string
	conf string
	db   *fakeDB
	ssl  *fakeSSL
	csrf string
}

func newEnv(t *testing.T) *env {
	d := t.TempDir()
	st, err := store.Open(filepath.Join(d, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hash, _ := auth.HashPassword("correct horse battery")
	st.CreateAdmin("admin", hash)

	r := &ols.Renderer{
		ConfDir: filepath.Join(d, "conf"), SitesRoot: filepath.Join(d, "sites"), ChallengeDir: filepath.Join(d, "acme"),
		SSLDir: filepath.Join(d, "ssl"), PanelHost: "panel.host.ro", PanelUpstream: "127.0.0.1:8090",
		PHPBinary: "/usr/local/lsws/lsphp85/bin/lsphp", DefaultCert: "c", DefaultKey: "k",
		ReloadTrigger: filepath.Join(d, "reload"),
	}
	os.MkdirAll(r.ConfDir, 0o750)
	os.MkdirAll(r.SitesRoot, 0o775)
	e := &env{t: t, root: r.SitesRoot, conf: r.ConfDir, db: &fakeDB{}, ssl: &fakeSSL{}}
	m := &sites.Manager{Store: st, OLS: r, DB: e.db, SSL: e.ssl, PHPVersion: "8.5"}
	s := &Server{Auth: auth.New(st), Sites: m, Store: st, PanelHost: "panel.host.ro", PHP: "8.5"}
	h, err := s.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	e.c = &http.Client{Jar: jar}
	e.url = ts.URL
	return e
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *env) get(p string) (int, string) {
	resp, err := e.c.Get(e.url + p)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if m := csrfRe.FindSubmatch(b); m != nil {
		e.csrf = string(m[1])
	}
	return resp.StatusCode, string(b)
}

func (e *env) post(p string, v url.Values) (int, string) {
	if _, ok := v["csrf"]; !ok {
		v.Set("csrf", e.csrf)
	}
	resp, err := e.c.PostForm(e.url+p, v)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if m := csrfRe.FindSubmatch(b); m != nil {
		e.csrf = string(m[1])
	}
	return resp.StatusCode, string(b)
}

func (e *env) login() {
	if code, body := e.post("/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}}); code != 200 || !strings.Contains(body, "Site nou") {
		e.t.Fatalf("login failed: %d", code)
	}
}

func TestAuthRequired(t *testing.T) {
	e := newEnv(t)
	if _, body := e.get("/"); !strings.Contains(body, "Autentificare") && !strings.Contains(body, "Parolă") {
		t.Fatal("dashboard served without login")
	}
	if code, _ := e.post("/login", url.Values{"username": {"admin"}, "password": {"wrong password!"}}); code != 401 {
		t.Fatalf("bad password: %d", code)
	}
	e.login()
	if code, _ := e.post("/sites", url.Values{"domain": {"x.ro"}, "kind": {"php"}, "csrf": {"forged"}}); code != 403 {
		t.Fatalf("forged CSRF accepted: %d", code)
	}
}

func TestSiteLifecycle(t *testing.T) {
	e := newEnv(t)
	e.login()

	_, body := e.post("/sites", url.Values{"domain": {"Shop.RO"}, "kind": {"php"}, "panel_alias": {"1"}})
	if !strings.Contains(body, "Site creat: shop.ro") {
		t.Fatalf("create site: %s", body)
	}
	if _, err := os.Stat(filepath.Join(e.root, "shop.ro", "public_html", "index.html")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.conf, "main.conf")); !strings.Contains(string(b), "site_shop_ro") {
		t.Fatal("vhost not in main.conf")
	}
	if _, body := e.post("/sites", url.Values{"domain": {"../etc"}, "kind": {"php"}}); !strings.Contains(body, "domeniu invalid") {
		t.Fatal("invalid domain not rejected")
	}

	// Database: password shown once.
	_, body = e.post("/sites/1/db", url.Values{"name": {"wp"}})
	if !strings.Contains(body, "shop_ro_wp") || !strings.Contains(body, "parolă:") {
		t.Fatalf("db create: %s", body)
	}
	if _, body := e.post("/sites/1/db", url.Values{"name": {"x;drop"}}); !strings.Contains(body, "nume invalid") {
		t.Fatal("bad db name accepted")
	}

	// SSL covers site and panel aliases, and the site moves to :443.
	e.post("/sites/1/ssl", url.Values{})
	if strings.Join(e.ssl.domains, ",") != "shop.ro,www.shop.ro,panel.shop.ro,admin.shop.ro" {
		t.Fatalf("ssl domains = %v", e.ssl.domains)
	}
	b, _ := os.ReadFile(filepath.Join(e.conf, "main.conf"))
	if https := string(b)[strings.Index(string(b), "listener hpanel_https"):]; !strings.Contains(https, "site_shop_ro") {
		t.Fatal("site not on :443 after SSL")
	}

	// File manager.
	e.post("/sites/1/files/newfile", url.Values{"dir": {"public_html"}, "name": {"info.php"}})
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/info.php"}, "content": {"<?php phpinfo();"}})
	if b, _ := os.ReadFile(filepath.Join(e.root, "shop.ro", "public_html", "info.php")); string(b) != "<?php phpinfo();" {
		t.Fatalf("saved = %q", b)
	}
	if _, body := e.get("/sites/1/files?p=public_html"); !strings.Contains(body, "info.php") {
		t.Fatal("file not listed")
	}
	if _, body := e.get("/sites/1/files/edit?p=../../../etc/passwd"); strings.Contains(body, "root:") {
		t.Fatal("path traversal")
	}

	// Delete needs the domain typed in.
	e.post("/sites/1/delete", url.Values{"confirm": {"nope"}})
	if _, err := os.Stat(filepath.Join(e.root, "shop.ro")); err != nil {
		t.Fatal("deleted without confirmation")
	}
	e.post("/sites/1/delete", url.Values{"confirm": {"shop.ro"}})
	if _, err := os.Stat(filepath.Join(e.root, "shop.ro")); !os.IsNotExist(err) {
		t.Fatal("site dir still there")
	}
	if len(e.db.dropped) != 1 || e.db.dropped[0] != "shop_ro_wp" {
		t.Fatalf("dropped = %v", e.db.dropped)
	}
}
