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
	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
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

type fakeSSL struct {
	domains []string
	opt     ssl.Options
}

func (f *fakeSSL) Issue(_ context.Context, d []string, cert, key string, opt ssl.Options) error {
	f.domains, f.opt = d, opt
	os.MkdirAll(filepath.Dir(cert), 0o700)
	os.WriteFile(cert, []byte("c"), 0o600)
	return os.WriteFile(key, []byte("k"), 0o600)
}

type fakeApps struct {
	specs   map[string]docker.Spec
	running map[string]bool
	pulled  []string
}

func (f *fakeApps) Pull(_ context.Context, image string) error {
	f.pulled = append(f.pulled, image)
	return nil
}
func (f *fakeApps) Create(_ context.Context, s docker.Spec) (string, error) {
	f.specs[s.Name] = s
	return s.Name, nil
}
func (f *fakeApps) Start(_ context.Context, n string) error   { f.running[n] = true; return nil }
func (f *fakeApps) Stop(_ context.Context, n string) error    { f.running[n] = false; return nil }
func (f *fakeApps) Restart(_ context.Context, n string) error { f.running[n] = true; return nil }
func (f *fakeApps) Remove(_ context.Context, n string) error {
	delete(f.specs, n)
	delete(f.running, n)
	return nil
}
func (f *fakeApps) Inspect(_ context.Context, n string) (docker.State, error) {
	if _, ok := f.specs[n]; !ok {
		return docker.State{}, nil
	}
	st := "exited"
	if f.running[n] {
		st = "running"
	}
	return docker.State{Exists: true, Status: st}, nil
}
func (f *fakeApps) Logs(_ context.Context, n string, _ int) (string, error) {
	return "ascult pe 20000\n", nil
}

type fakeDNS struct {
	records map[string]string // name -> ip
	proxied map[string]bool
}

func (f *fakeDNS) Verify(context.Context) error { return nil }
func (f *fakeDNS) ZoneFor(_ context.Context, d string) (string, string, error) {
	return "zone1", d, nil
}
func (f *fakeDNS) Upsert(_ context.Context, _, _, name, content string, proxied bool) error {
	f.records[name], f.proxied[name] = content, proxied
	return nil
}
func (f *fakeDNS) DeleteOwned(_ context.Context, _, name string) error {
	delete(f.records, name)
	return nil
}

type env struct {
	apps *fakeApps
	dns  *fakeDNS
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
	e := &env{t: t, root: r.SitesRoot, conf: r.ConfDir, db: &fakeDB{}, ssl: &fakeSSL{},
		apps: &fakeApps{specs: map[string]docker.Spec{}, running: map[string]bool{}},
		dns:  &fakeDNS{records: map[string]string{}, proxied: map[string]bool{}}}
	m := &sites.Manager{Store: st, OLS: r, DB: e.db, SSL: e.ssl, PHPVersion: "8.5",
		Apps: e.apps, PortMin: 20000, PortMax: 20010, DefaultIP: "203.0.113.7",
		DNS: func(string) sites.DNSProvider { return e.dns }}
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

func TestNodeAppProxyAndCloudflare(t *testing.T) {
	e := newEnv(t)
	e.login()

	// Cloudflare token first, so new sites get DNS records.
	e.get("/settings")
	if _, body := e.post("/settings", url.Values{"section": {"cloudflare"}, "cf_token": {"tok-1234567890"}}); !strings.Contains(body, "Setări salvate") {
		t.Fatalf("save token: %s", body)
	}
	if _, body := e.get("/settings"); strings.Contains(body, "tok-1234567890") {
		t.Fatal("token shown in clear")
	}

	_, body := e.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"node"}, "node_version": {"22"},
		"env": {"API_KEY=abc"}, "panel_alias": {"1"}, "cloudflare": {"1"}, "cf_proxied": {"1"}})
	if !strings.Contains(body, "Site creat: app.ro") {
		t.Fatalf("create node site: %s", body)
	}
	spec, ok := e.apps.specs["hpapp-app_ro"]
	if !ok || !e.apps.running["hpapp-app_ro"] {
		t.Fatalf("container not created/started: %+v", e.apps.specs)
	}
	if spec.Image != "node:22-alpine" || spec.HostPort != 20000 || spec.ContainerPort != 20000 {
		t.Fatalf("spec = %+v", spec)
	}
	envs := strings.Join(spec.Env, " ")
	if !strings.Contains(envs, "API_KEY=abc") || !strings.Contains(envs, "PORT=20000") {
		t.Fatalf("env = %v", spec.Env)
	}
	if _, err := os.Stat(filepath.Join(e.root, "app.ro", "app", "index.js")); err != nil {
		t.Fatal("sample app missing")
	}
	vh, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_app_ro.conf"))
	if !strings.Contains(string(vh), "address                 127.0.0.1:20000") {
		t.Fatalf("vhost not proxied to app:\n%s", vh)
	}
	for _, n := range []string{"app.ro", "www.app.ro", "panel.app.ro", "admin.app.ro"} {
		if e.dns.records[n] != "203.0.113.7" || !e.dns.proxied[n] {
			t.Fatalf("dns %s = %q proxied=%v", n, e.dns.records[n], e.dns.proxied[n])
		}
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "rulează") {
		t.Fatal("state not shown")
	}

	// SSL goes through DNS-01 with the saved token.
	e.post("/sites/1/ssl", url.Values{})
	if e.ssl.opt.CloudflareToken != "tok-1234567890" {
		t.Fatalf("ssl options = %+v", e.ssl.opt)
	}

	// Stop, logs, invalid env.
	e.post("/sites/1/app/stop", url.Values{})
	if e.apps.running["hpapp-app_ro"] {
		t.Fatal("stop ignored")
	}
	if _, body := e.get("/sites/1/logs"); !strings.Contains(body, "ascult pe 20000") {
		t.Fatal("app logs not shown")
	}
	if _, body := e.post("/sites/1/app", url.Values{"env": {"BAD KEY=1"}}); !strings.Contains(body, "invalid") {
		t.Fatal("bad env accepted")
	}

	// Reverse proxy site; second app gets the next port.
	e.post("/sites", url.Values{"domain": {"api.ro"}, "kind": {"proxy"}, "upstream": {"10.0.0.5:8080"}})
	vh, _ = os.ReadFile(filepath.Join(e.conf, "vhosts", "site_api_ro.conf"))
	if !strings.Contains(string(vh), "10.0.0.5:8080") {
		t.Fatal("proxy upstream missing")
	}
	if _, body := e.post("/sites", url.Values{"domain": {"bad.ro"}, "kind": {"proxy"}, "upstream": {"x;y"}}); !strings.Contains(body, "upstream invalid") {
		t.Fatal("bad upstream accepted")
	}
	e.post("/sites", url.Values{"domain": {"web.ro"}, "kind": {"docker"}, "image": {"nginx:alpine"}, "container_port": {"80"}, "mount_path": {"/usr/share/nginx/html"}})
	if s := e.apps.specs["hpapp-web_ro"]; s.HostPort != 20001 || s.ContainerPort != 80 || len(s.Binds) != 1 {
		t.Fatalf("docker spec = %+v", s)
	}

	// Delete removes container and DNS records.
	e.post("/sites/1/delete", url.Values{"confirm": {"app.ro"}})
	if _, ok := e.apps.specs["hpapp-app_ro"]; ok {
		t.Fatal("container left behind")
	}
	if len(e.dns.records) != 0 {
		t.Fatalf("dns left behind: %v", e.dns.records)
	}
}
