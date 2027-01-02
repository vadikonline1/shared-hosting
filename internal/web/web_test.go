package web

import (
	"archive/tar"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type fakeDB struct{ created, dropped []string }

func (f *fakeDB) EnsureTool(context.Context, string, string, string) error { return nil }
func (f *fakeDB) DropTool(context.Context, string) error                   { return nil }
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
	calls   []string         // authority of every request
	fail    map[string]error // by authority
	forgot  []string
	noDNS01 error      // the wildcard validation fails
	badHost string     // HTTP validation of this name fails
	names   [][]string // of every certificate issued
}

func (f *fakeSSL) Forget(d string) error { f.forgot = append(f.forgot, d); return nil }

func (f *fakeSSL) Issue(_ context.Context, d []string, cert, key string, opt ssl.Options) error {
	f.domains, f.opt = d, opt
	f.calls = append(f.calls, opt.CA)
	if err := f.fail[opt.CA]; err != nil {
		return err
	}
	if opt.CloudflareToken != "" && f.noDNS01 != nil {
		return f.noDNS01
	}
	if opt.CloudflareToken == "" && slices.Contains(d, f.badHost) {
		return errors.New("validare eșuată: " + f.badHost)
	}
	f.names = append(f.names, d)
	os.MkdirAll(filepath.Dir(cert), 0o700)
	os.WriteFile(cert, testCert(ssl.CAName(opt.CA), time.Now(), 90*24*time.Hour, d...), 0o600)
	return os.WriteFile(key, []byte("k"), 0o600)
}

type fakeApps struct {
	specs   map[string]docker.Spec
	running map[string]bool
	pulled  []string
	built   map[string][]string // tag -> files in the build context
	noImage bool                // Create finds no image until it is pulled
	newest  string              // digest that every tag points to
	broken  string              // containers of this image keep stopping
	dropped []string            // RemoveImage
	noCPU   bool                // the daemon can't limit the processor
	dead    bool                // the containers keep stopping
	logs    string
	owned   []map[string]string // Own
	noOwner bool                // the program stops: its data is not its own
	once    []docker.Spec       // RunOnce
	typed   []string            // answers given in RunOnce
	onOnce  func(docker.Spec) (string, error)
}

func (f *fakeApps) RunOnce(_ context.Context, s docker.Spec, answers ...docker.Answer) (string, error) {
	f.once = append(f.once, s)
	for _, a := range answers {
		f.typed = append(f.typed, a.Reply)
	}
	if f.onOnce != nil {
		return f.onOnce(s)
	}
	return "Password for user 'uid=admin' updated.", nil
}

func (f *fakeApps) Build(_ context.Context, r io.Reader, tag string) error {
	tr := tar.NewReader(r)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		names = append(names, h.Name)
	}
	if f.built == nil {
		f.built = map[string][]string{}
	}
	f.built[tag] = names
	return nil
}

func (f *fakeApps) Pull(_ context.Context, image string) error {
	f.noImage = false
	f.pulled = append(f.pulled, image)
	return nil
}
func (f *fakeApps) ImageDigest(_ context.Context, image string) (string, error) {
	name, _, _ := strings.Cut(image, ":")
	return name + "@sha256:" + cmp.Or(f.newest, "a1"), nil
}
func (f *fakeApps) RemoveImage(_ context.Context, image string) error {
	f.dropped = append(f.dropped, image)
	return nil
}
func (f *fakeApps) Create(_ context.Context, s docker.Spec) (string, error) {
	if f.noImage {
		return "", docker.ErrNoImage
	}
	f.specs[s.Name] = s
	return s.Name, nil
}
func (f *fakeApps) Start(_ context.Context, n string) error {
	if _, ok := f.specs[n]; !ok {
		return docker.ErrNoSuchContainer
	}
	f.running[n] = true
	return nil
}
func (f *fakeApps) Stop(_ context.Context, n string) error { f.running[n] = false; return nil }
func (f *fakeApps) Restart(ctx context.Context, n string) error {
	return f.Start(ctx, n)
}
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
	if f.running[n] && !f.noOwner {
		st = "running"
	}
	restarts := 0
	if f.dead || f.broken != "" && f.specs[n].Image == f.broken {
		restarts = 5
	}
	return docker.State{Exists: true, Status: st, Restarts: restarts}, nil
}
func (f *fakeApps) Logs(_ context.Context, n string, _ int) (string, error) {
	return cmp.Or(f.logs, "ascult pe 20000\n"), nil
}

func (f *fakeApps) ProjectLogs(ctx context.Context, n string, tail int) (string, error) {
	return f.Logs(ctx, n, tail)
}

func (f *fakeApps) CPULimits(context.Context) (bool, error) { return !f.noCPU, nil }

// Own does what Docker does with the mounts of a new container. A program
// that wants its data to itself stops until it gets the files too.
func (f *fakeApps) Own(_ context.Context, n string, dirs map[string]string) (given []string, _ error) {
	f.owned = append(f.owned, maps.Clone(dirs))
	for dir, from := range dirs {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			return given, err
		}
		given = append(given, dir)
		if from != "" {
			if err := os.CopyFS(dir, os.DirFS(from)); err != nil {
				return given, err
			}
			f.noOwner = false
		}
	}
	return given, nil
}

func (f *fakeApps) CopyLogs(_ context.Context, n string, w io.Writer) error {
	_, err := io.WriteString(w, "toate liniile\n")
	return err
}

type fakeDNS struct {
	noZone    []string          // domains outside the Cloudflare account
	records   map[string]string // name -> ip
	proxied   map[string]bool
	typed     map[string]cloudflare.Record // "TYPE name prefix" -> record (Ensure)
	foreignMX string                       // a domain whose MX was set by hand
}

func (f *fakeDNS) Verify(context.Context) error { return nil }
func (f *fakeDNS) ZoneFor(_ context.Context, d string) (string, string, error) {
	if slices.Contains(f.noZone, d) {
		return "", "", cloudflare.ErrNoZone
	}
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
func (f *fakeDNS) Ensure(_ context.Context, _ string, r cloudflare.Record, _ func(cloudflare.Record) bool) error {
	if f.typed == nil {
		f.typed = map[string]cloudflare.Record{}
	}
	key := r.Type + " " + r.Name + " " + strings.SplitN(r.Content, " ", 2)[0]
	if r.Name == f.foreignMX && r.Type == "MX" {
		return cloudflare.ErrForeign
	}
	f.typed[key] = r
	return nil
}
func (f *fakeDNS) DeleteOwnedTypes(_ context.Context, _, name string, types ...string) error {
	for k, r := range f.typed {
		if r.Name == name && slices.Contains(types, r.Type) {
			delete(f.typed, k)
		}
	}
	return nil
}

func (f *fakeDNS) ListRecords(context.Context, string) ([]cloudflare.Record, error) {
	var out []cloudflare.Record
	for n, ip := range f.records {
		out = append(out, cloudflare.Record{ID: "A " + n, Type: "A", Name: n, Content: ip, TTL: 1, Proxied: f.proxied[n], Comment: cloudflare.Marker})
	}
	for k, r := range f.typed {
		r.ID, r.TTL = "T "+k, 1
		out = append(out, r)
	}
	if f.foreignMX != "" {
		p := 1
		out = append(out, cloudflare.Record{ID: "MX", Type: "MX", Name: f.foreignMX, Content: "aspmx.l.google.com", TTL: 1, Priority: &p})
	}
	return out, nil
}
func (f *fakeDNS) GetRecord(ctx context.Context, zone, id string) (cloudflare.Record, error) {
	list, _ := f.ListRecords(ctx, zone)
	for _, r := range list {
		if r.ID == id {
			return r, nil
		}
	}
	return cloudflare.Record{}, cloudflare.ErrNoRecord
}
func (f *fakeDNS) CreateRecord(ctx context.Context, zone string, r cloudflare.Record) (cloudflare.Record, error) {
	if r.Type == "A" {
		f.records[r.Name], f.proxied[r.Name] = r.Content, r.Proxied
		r.ID = "A " + r.Name
		return r, nil
	}
	f.Ensure(ctx, zone, r, nil)
	r.ID = "T " + r.Type + " " + r.Name + " " + strings.SplitN(r.Content, " ", 2)[0]
	return r, nil
}
func (f *fakeDNS) PatchRecord(ctx context.Context, zone, id string, r cloudflare.Record) (cloudflare.Record, error) {
	f.DeleteRecord(ctx, zone, id)
	r.Comment = cloudflare.Marker
	return f.CreateRecord(ctx, zone, r)
}
func (f *fakeDNS) DeleteRecord(_ context.Context, _, id string) error {
	if n, ok := strings.CutPrefix(id, "A "); ok {
		delete(f.records, n)
	}
	delete(f.typed, strings.TrimPrefix(id, "T "))
	return nil
}

type fakeDumper struct{ dumped, imported []string }

func (f *fakeDumper) Dump(_ context.Context, db, path string) error {
	f.dumped = append(f.dumped, db)
	return os.WriteFile(path, []byte("-- dump "+db), 0o600)
}
func (f *fakeDumper) Import(_ context.Context, db, _ string, r io.Reader) error {
	b, _ := io.ReadAll(r)
	f.imported = append(f.imported, db+":"+string(b))
	return nil
}

// fakeRestic records calls and answers like restic does.
const fakeRestic = `#!/bin/sh
echo "$@" >> "$RESTIC_CACHE_DIR.log"
shift 2 # --repo X
case "$1" in
  cat) exit 1 ;;
  init) exit 0 ;;
  backup) echo '{"message_type":"status"}'; echo '{"message_type":"summary","snapshot_id":"abcdef0123456789"}' ;;
  forget) exit 0 ;;
  snapshots) echo '[{"id":"abcdef0123456789","short_id":"abcdef01","time":"2026-12-15T03:00:00Z","paths":["/x"]}]' ;;
  restore) mkdir -p "$4/home/hpsites/x/databases" && echo restored > "$4/home/hpsites/x/databases/x.sql" ;;
esac
`

type env struct {
	srv      *Server
	mailDir  string
	vmail    string
	cronFile string
	dumps    *fakeDumper
	apps     *fakeApps
	dns      *fakeDNS
	t        *testing.T
	c        *http.Client
	url      string
	root     string
	conf     string
	db       *fakeDB
	ssl      *fakeSSL
	hosts    map[string]string // DNS answers other than this server ("" = no record)
	csrf     string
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
		PHPBinary: "/usr/local/lsws/lsphp85/bin/lsphp", DefaultCert: filepath.Join(d, "default.crt"), DefaultKey: filepath.Join(d, "default.key"),
		ReloadTrigger: filepath.Join(d, "reload"),
	}
	os.MkdirAll(r.ConfDir, 0o750)
	os.MkdirAll(r.SitesRoot, 0o775)
	os.WriteFile(r.DefaultCert, []byte("c"), 0o600)
	os.WriteFile(r.DefaultKey, []byte("k"), 0o600)
	e := &env{t: t, root: r.SitesRoot, conf: r.ConfDir, db: &fakeDB{}, ssl: &fakeSSL{},
		apps: &fakeApps{specs: map[string]docker.Spec{}, running: map[string]bool{}},
		dns:  &fakeDNS{records: map[string]string{}, proxied: map[string]bool{}}}
	e.cronFile = filepath.Join(d, "jobs.json")
	e.mailDir, e.vmail = filepath.Join(d, "mail"), filepath.Join(d, "vmail")
	os.MkdirAll(filepath.Join(e.mailDir, "dkim"), 0o750)
	os.MkdirAll(filepath.Join(e.mailDir, "tls"), 0o750)
	os.MkdirAll(e.vmail, 0o770)
	os.WriteFile(filepath.Join(e.mailDir, "dovecot-version"), []byte("2.4.2\n"), 0o640)
	e.dumps = &fakeDumper{}
	restic := filepath.Join(d, "restic")
	os.WriteFile(restic, []byte(fakeRestic), 0o755)
	m := &sites.Manager{Store: st, OLS: r, DB: e.db, SSL: e.ssl, PHPVersion: "8.5",
		CronFile: e.cronFile, CronPathExt: "/usr/local/lsws/lsphp85/bin",
		Backups: &sites.Backups{Runner: &backup.Runner{Bin: restic, CacheDir: filepath.Join(d, "cache")}, Dumper: e.dumps, TmpDir: filepath.Join(d, "btmp")},
		Apps:    e.apps, PortMin: 20000, PortMax: 20010, DefaultIP: "203.0.113.7",
		DNS: func(string) sites.DNSProvider { return e.dns },
		Resolve: func(_ context.Context, h string) ([]string, error) {
			if ip, ok := e.hosts[h]; ok {
				if ip == "" {
					return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
				}
				return []string{ip}, nil
			}
			return []string{"203.0.113.7"}, nil
		},
		Mail: &mail.Dir{Path: e.mailDir, VmailDir: e.vmail, ReloadTrigger: filepath.Join(d, "mail-reload")}, MailHost: "panel.host.ro"}
	s := &Server{Auth: auth.New(st), Sites: m, Store: st, PanelHost: "panel.host.ro", PHP: "8.5", SFTPListen: ":2222", UploadDir: filepath.Join(d, "uploads")}
	e.srv = s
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
	if _, err := os.Stat(filepath.Join(e.root, "shop.ro", "public_html", "shop.ro", "index.html")); err != nil {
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
	e.post("/sites/1/files/newfile", url.Values{"dir": {"public_html/shop.ro"}, "name": {"info.php"}})
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/shop.ro/info.php"}, "content": {"<?php phpinfo();"}})
	if b, _ := os.ReadFile(filepath.Join(e.root, "shop.ro", "public_html", "shop.ro", "info.php")); string(b) != "<?php phpinfo();" {
		t.Fatalf("saved = %q", b)
	}
	if _, body := e.get("/sites/1/files?p=public_html/shop.ro"); !strings.Contains(body, "info.php") {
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
	// Docker lost the container: start makes it again.
	delete(e.apps.specs, "hpapp-app_ro")
	e.post("/sites/1/app/start", url.Values{})
	if _, ok := e.apps.specs["hpapp-app_ro"]; !ok || !e.apps.running["hpapp-app_ro"] {
		t.Fatal("start did not recreate the missing container")
	}
	e.post("/sites/1/app/stop", url.Values{})
	if e.apps.running["hpapp-app_ro"] {
		t.Fatal("stop ignored")
	}
	if _, body := e.get("/sites/1/logs"); !strings.Contains(body, "ascult pe 20000") {
		t.Fatal("app logs not shown")
	}
	if _, body := e.get("/sites/1/logs/download?f=app"); body != "toate liniile\n" {
		t.Fatal("app logs not downloaded: " + body)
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
	if s := e.apps.specs["hpapp-web_ro"]; s.HostPort != 20001 || s.ContainerPort != 80 || len(s.Binds) != 2 {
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

func TestCronSFTPBackup(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"blog.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"wp"}})

	// Cron
	if _, body := e.post("/sites/1/cron", url.Values{"schedule": {"*/5 * * * *"}, "command": {"php wp-cron.php"}}); !strings.Contains(body, "Job cron adăugat") {
		t.Fatalf("cron add: %s", body)
	}
	if _, body := e.post("/sites/1/cron", url.Values{"schedule": {"61 * * * *"}, "command": {"x"}}); !strings.Contains(body, "câmpul 1") {
		t.Fatal("bad schedule accepted")
	}
	b, _ := os.ReadFile(e.cronFile)
	if !strings.Contains(string(b), `"command": "php wp-cron.php"`) || !strings.Contains(string(b), "lsphp85") {
		t.Fatalf("jobs file = %s", b)
	}
	e.post("/sites/1/cron/1/disable", url.Values{})
	if b, _ := os.ReadFile(e.cronFile); strings.Contains(string(b), "wp-cron") {
		t.Fatal("disabled job still in jobs file")
	}

	// SFTP
	if _, body := e.post("/sites/1/sftp", url.Values{"username": {"deploy"}, "password": {"scurta"}}); !strings.Contains(body, "12 caractere") {
		t.Fatal("short password accepted")
	}
	if _, body := e.post("/sites/1/sftp", url.Values{"username": {"deploy"}, "password": {"o-parola-lunga-1"}}); !strings.Contains(body, "Cont SFTP creat") {
		t.Fatalf("sftp add: %s", body)
	}
	if _, body := e.get("/sites/1"); strings.Contains(body, "o-parola-lunga-1") || !strings.Contains(body, "deploy") {
		t.Fatal("sftp listing wrong")
	}

	// Backup target, run, snapshots, restore, import.
	_, body := e.post("/backups/targets", url.Values{"name": {"local"}, "kind": {"local"}, "path": {filepath.Join(e.root, "..", "bk")}})
	if !strings.Contains(body, "Parola depozitului restic") {
		t.Fatalf("target add: %s", body)
	}
	if _, body := e.post("/backups/targets", url.Values{"name": {"x"}, "kind": {"s3"}, "bucket": {"B!"}}); !strings.Contains(body, "invalid") {
		t.Fatal("bad s3 target accepted")
	}
	if _, body := e.post("/sites/1/backups/now", url.Values{"target": {"1"}}); !strings.Contains(body, "Backup creat") {
		t.Fatalf("backup now: %s", body)
	}
	if len(e.dumps.dumped) != 1 || e.dumps.dumped[0] != "blog_ro_wp" {
		t.Fatalf("dumped = %v", e.dumps.dumped)
	}
	if _, body := e.get("/backups"); !strings.Contains(body, "snapshot abcdef0123456789") {
		t.Fatal("run not recorded")
	}
	if _, body := e.get("/sites/1/backups"); !strings.Contains(body, "abcdef01") {
		t.Fatal("snapshots not listed")
	}
	_, body = e.post("/sites/1/backups/restore", url.Values{"target": {"1"}, "snapshot": {"abcdef0123456789"}})
	if !strings.Contains(body, "Restaurat în restore-") {
		t.Fatalf("restore: %s", body)
	}
	if _, body := e.post("/sites/1/backups/restore", url.Values{"target": {"1"}, "snapshot": {"--target=/"}}); !strings.Contains(body, "snapshot invalid") {
		t.Fatalf("option injection in snapshot id: %s", body)
	}
	matches, _ := filepath.Glob(filepath.Join(e.root, "blog.ro", "restore-*", "home", "hpsites", "x", "databases", "x.sql"))
	if len(matches) != 1 {
		t.Fatal("restore dir missing")
	}
	rel, _ := filepath.Rel(filepath.Join(e.root, "blog.ro"), matches[0])
	if _, body := e.post("/sites/1/backups/import", url.Values{"db": {"1"}, "path": {rel}}); !strings.Contains(body, "importat") {
		t.Fatalf("import: %s", body)
	}
	if len(e.dumps.imported) != 1 || !strings.HasPrefix(e.dumps.imported[0], "blog_ro_wp:restored") {
		t.Fatalf("imported = %v", e.dumps.imported)
	}
	if _, body := e.post("/sites/1/backups/import", url.Values{"db": {"1"}, "path": {"../../../etc/passwd"}}); strings.Contains(body, "importat") {
		t.Fatal("import outside site")
	}

	// Archives in the site's own backup/ dir, kept 2.
	if _, body := e.post("/backups/targets", url.Values{"name": {"insite"}, "kind": {"site"}, "schedule": {"daily"}, "keep": {"2"}}); !strings.Contains(body, "backup/ al fiecărui site") {
		t.Fatalf("site target: %s", body)
	}
	if _, body := e.get("/backups"); !strings.Contains(body, "zilnic · ultimele 2") {
		t.Fatal("schedule not shown")
	} else if !strings.Contains(body, `data-open="target-2"`) || !strings.Contains(body, `<dialog id="target-2"`) {
		t.Fatal("edit dialog missing")
	}
	for i := 0; i < 3; i++ {
		if _, body := e.post("/sites/1/backups/now", url.Values{"target": {"2"}}); !strings.Contains(body, "Backup creat") {
			t.Fatalf("site backup: %s", body)
		}
		time.Sleep(1100 * time.Millisecond)
	}
	arch, _ := filepath.Glob(filepath.Join(e.root, "blog.ro", "backup", "blog.ro-*.tar.gz"))
	if len(arch) != 2 {
		t.Fatalf("archives kept = %d", len(arch))
	}
	_, body = e.post("/sites/1/backups/restore", url.Values{"target": {"2"}, "snapshot": {filepath.Base(arch[1])}})
	if !strings.Contains(body, "Restaurat în restore-") {
		t.Fatalf("archive restore: %s", body)
	}
	if m, _ := filepath.Glob(filepath.Join(e.root, "blog.ro", "restore-*", "files", "public_html")); len(m) != 1 {
		t.Fatal("archive restore missing files/")
	}
	if m, _ := filepath.Glob(filepath.Join(e.root, "blog.ro", "restore-*", "files", "restore-*")); len(m) != 0 {
		t.Fatal("restore dirs were archived")
	}
	if _, body := e.post("/sites/1/backups/restore", url.Values{"target": {"2"}, "snapshot": {"../../x.tar.gz"}}); !strings.Contains(body, "snapshot invalid") {
		t.Fatal("bad archive name accepted")
	}
	if _, body := e.post("/backups/targets/2/schedule", url.Values{"schedule": {"odd"}}); !strings.Contains(body, "Programare actualizată") {
		t.Fatal(body)
	}
	if _, body := e.get("/backups"); !strings.Contains(body, "luni, miercuri, vineri · ultimele 5") {
		t.Fatal("schedule update not shown")
	}
}

func TestMail(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.get("/settings")
	e.post("/settings", url.Values{"section": {"cloudflare"}, "cf_token": {"tok-1234567890"}})
	e.post("/sites", url.Values{"domain": {"posta.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	e.post("/sites", url.Values{"domain": {"google.ro"}, "kind": {"static"}, "cloudflare": {"1"}})
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(e.mailDir, n)); return string(b) }

	_, body := e.get("/sites/1")
	if !strings.Contains(body, "Activează e-mail") {
		t.Fatal("no enable button")
	}
	if _, body := e.post("/sites/1/mail/enable", url.Values{}); !strings.Contains(body, "E-mail activat pentru posta.ro") {
		t.Fatalf("enable: %s", body)
	}
	if read("domains") != "posta.ro\n" || read("dkim_domains") != "posta.ro: posta.ro\n" {
		t.Fatalf("domains=%q dkim=%q", read("domains"), read("dkim_domains"))
	}
	for _, k := range []string{"MX posta.ro mail.posta.ro", "TXT posta.ro v=spf1", "TXT hpanel._domainkey.posta.ro v=DKIM1;", "TXT _dmarc.posta.ro v=DMARC1;"} {
		if _, ok := e.dns.typed[k]; !ok {
			t.Fatalf("missing DNS %q in %v", k, e.dns.typed)
		}
	}
	if r := e.dns.typed["TXT posta.ro v=spf1"]; r.Content != "v=spf1 mx a:mail.posta.ro ip4:203.0.113.7 ~all" {
		t.Fatalf("spf = %q", r.Content)
	}
	if r := e.dns.typed["MX posta.ro mail.posta.ro"]; r.Priority == nil || *r.Priority != 10 {
		t.Fatalf("mx = %+v", r)
	}

	// A domain whose MX points elsewhere keeps it.
	e.dns.foreignMX = "google.ro"
	if _, body := e.post("/sites/2/mail/enable", url.Values{}); !strings.Contains(body, "E-mail activat") {
		t.Fatalf("enable 2: %s", body)
	}
	if _, body := e.post("/sites/2/mail/dns", url.Values{}); !strings.Contains(body, "Lăsate neschimbate (există deja, nu sunt create de panel): MX google.ro") {
		t.Fatalf("foreign MX not reported: %s", body)
	}

	if _, body := e.post("/sites/1/mail/mailbox", url.Values{"local": {"Ana"}, "password": {"scurta"}}); !strings.Contains(body, "cel puțin 10") {
		t.Fatalf("short password accepted: %s", body)
	}
	if _, body := e.post("/sites/1/mail/mailbox", url.Values{"local": {"Ana"}, "password": {"parola-lunga-1"}, "quota_mb": {"500"}}); !strings.Contains(body, "Căsuță creată") {
		t.Fatalf("mailbox: %s", body)
	}
	pw := read("passwd")
	if !strings.HasPrefix(pw, "ana@posta.ro:$6$rounds=50000$") || !strings.HasSuffix(pw, "::::::userdb_quota_storage_size=500M\n") {
		t.Fatalf("passwd = %q", pw)
	}
	hash := strings.Split(pw, ":")[1]
	if !mail.CheckPassword(hash, "parola-lunga-1") {
		t.Fatal("hash does not verify")
	}
	if read("mailboxes") != "ana@posta.ro:\n" {
		t.Fatalf("mailboxes = %q", read("mailboxes"))
	}
	if _, body := e.post("/sites/1/mail/alias", url.Values{"local": {"ana"}, "dest": {"x@y.ro"}}); !strings.Contains(body, "deja folosit") {
		t.Fatalf("alias over mailbox: %s", body)
	}
	for _, bad := range []string{"|/bin/sh", "/etc/passwd", "a@b.ro\nc@d.ro:", ":include:/etc/x"} {
		if _, body := e.post("/sites/1/mail/alias", url.Values{"local": {"x"}, "dest": {bad}}); !strings.Contains(body, "invalid") {
			t.Fatalf("bad dest %q accepted", bad)
		}
	}
	if _, body := e.post("/sites/1/mail/alias", url.Values{"local": {"info"}, "dest": {"ana@posta.ro, Cineva@Gmail.com"}}); !strings.Contains(body, "Alias creat") {
		t.Fatalf("alias: %s", body)
	}
	if read("aliases") != "info@posta.ro: ana@posta.ro, cineva@gmail.com\n" {
		t.Fatalf("aliases = %q", read("aliases"))
	}
	_, body = e.get("/sites/1")
	for _, want := range []string{"ana@posta.ro", "500 MB", "info@posta.ro", "v=DKIM1; k=rsa; p=", "port 993"} {
		if !strings.Contains(body, want) {
			t.Fatalf("site page lacks %q", want)
		}
	}
	if _, body := e.post("/sites/1/mail/disable", url.Values{}); !strings.Contains(body, "șterge mai întâi") {
		t.Fatalf("disable with mailboxes: %s", body)
	}

	// Password change keeps the quota field format; delete removes stored mail.
	e.post("/sites/1/mail/mailbox/1/password", url.Values{"password": {"alta-parola-22"}})
	e.post("/sites/1/mail/mailbox/1/update", url.Values{"quota_mb": {"0"}})
	if pw := read("passwd"); strings.Contains(pw, hash) || !strings.HasSuffix(pw, "::::::\n") {
		t.Fatalf("passwd after update = %q", pw)
	}
	os.MkdirAll(filepath.Join(e.vmail, "posta.ro", "ana", "Maildir", "new"), 0o770)
	os.WriteFile(filepath.Join(e.vmail, "posta.ro", "ana", "Maildir", "new", "1"), []byte("Subject: x\n\nsalut"), 0o660)
	if _, body := e.get("/sites/1"); !strings.Contains(body, "17 B") {
		t.Fatal("usage not shown")
	}
	if _, body := e.post("/sites/1/mail/mailbox/1/delete", url.Values{}); !strings.Contains(body, "Căsuță ștearsă") {
		t.Fatalf("delete mailbox: %s", body)
	}
	if _, err := os.Stat(filepath.Join(e.vmail, "posta.ro", "ana")); !os.IsNotExist(err) {
		t.Fatal("mail not removed")
	}
	if read("mailboxes") != "" || read("passwd") != "" {
		t.Fatal("mailbox still in files")
	}

	// Deleting the site removes the alias, DKIM key and DNS records.
	e.get("/sites/1")
	if _, body := e.post("/sites/1/delete", url.Values{"confirm": {"posta.ro"}}); !strings.Contains(body, "Site șters") {
		t.Fatalf("delete site: %s", body)
	}
	if read("domains") != "google.ro\n" || read("aliases") != "" {
		t.Fatalf("after delete: domains=%q aliases=%q", read("domains"), read("aliases"))
	}
	if _, err := os.Stat(filepath.Join(e.mailDir, "dkim", "posta.ro.key")); !os.IsNotExist(err) {
		t.Fatal("dkim key left")
	}
	for k := range e.dns.typed {
		if strings.Contains(k, "posta.ro") {
			t.Fatalf("DNS left: %s", k)
		}
	}
}

// as returns a client with its own cookies, for a second user.
func (e *env) as() *env {
	o := *e
	jar, _ := cookiejar.New(nil)
	o.c = &http.Client{Jar: jar}
	o.csrf = ""
	return &o
}

var secretRe = regexp.MustCompile(`cheia: <code>([A-Z2-7]+)</code>`)
var recoveryRe = regexp.MustCompile(`(?s)<pre>(.*?)</pre>`)

func TestUsersRolesAnd2FA(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"al-meu.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"strain.ro"}, "kind": {"php"}})
	e.get("/users")
	if _, body := e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}, "role": {"client"}, "sites": {"1"}}); !strings.Contains(body, "Utilizator creat: ion") {
		t.Fatalf("create user: %s", body)
	}
	if _, body := e.post("/users", url.Values{"username": {"Ion Rău"}, "password": {"parola-ion-123"}, "role": {"client"}}); !strings.Contains(body, "invalid") {
		t.Fatal("bad username accepted")
	}

	ion := e.as()
	if code, body := ion.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}}); code != 200 || !strings.Contains(body, "al-meu.ro") || strings.Contains(body, "strain.ro") || strings.Contains(body, "Site nou") {
		t.Fatalf("client dashboard: %d %s", code, body)
	}
	if code, _ := ion.get("/sites/2"); code != 404 {
		t.Fatalf("other site visible to client: %d", code)
	}
	if code, _ := ion.get("/sites/2/files"); code != 404 {
		t.Fatalf("other site files visible: %d", code)
	}
	_, body := ion.get("/sites/1")
	if strings.Contains(body, "Șterge definitiv") || strings.Contains(body, "/mail/enable\"") || strings.Contains(body, "/sites/1/dns\"") {
		t.Fatal("client sees admin-only actions")
	}
	for _, p := range []string{"/sites", "/sites/1/delete", "/sites/1/dns", "/settings", "/users", "/backups/schedule", "/sites/1/mail/enable", "/panel/ssl"} {
		if code, _ := ion.post(p, url.Values{"domain": {"x.ro"}, "kind": {"php"}, "confirm": {"al-meu.ro"}}); code != 403 {
			t.Errorf("client POST %s: %d", p, code)
		}
	}
	for _, p := range []string{"/settings", "/users", "/backups"} {
		if code, _ := ion.get(p); code != 403 {
			t.Errorf("client GET %s: %d", p, code)
		}
	}
	ion.get("/sites/1")
	if _, body := ion.post("/sites/1/db", url.Values{"name": {"blog"}}); !strings.Contains(body, "al_meu_ro_blog") {
		t.Fatalf("client cannot manage own site: %s", body)
	}
	if _, err := os.Stat(filepath.Join(e.root, "al-meu.ro")); err != nil {
		t.Fatal("site gone")
	}

	// 2FA for ion.
	ion.get("/account")
	_, body = ion.post("/account/totp-start", url.Values{})
	m := secretRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no secret shown: %s", body)
	}
	secret := m[1]
	if resp, err := ion.c.Get(ion.url + "/account/totp.png"); err != nil || resp.Header.Get("Content-Type") != "image/png" {
		t.Fatal("no QR image")
	}
	t0 := time.Now()
	timeNow = func() time.Time { return t0 }
	defer func() { timeNow = time.Now }()
	if _, body := ion.post("/account/totp-confirm", url.Values{"code": {"000000"}}); !strings.Contains(body, "cod greșit") {
		t.Fatalf("bad code accepted: %s", body)
	}
	_, body = ion.post("/account/totp-confirm", url.Values{"code": {auth.TOTPCode(secret, t0)}})
	rm := recoveryRe.FindStringSubmatch(body)
	if !strings.Contains(body, "doi pași e activă") || rm == nil {
		t.Fatalf("confirm: %s", body)
	}
	recovery := strings.Fields(rm[1])
	if len(recovery) != 8 {
		t.Fatalf("recovery codes: %v", recovery)
	}

	// Log in again: password alone is not enough.
	ion2 := e.as()
	if code, body := ion2.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}}); code != 200 || !strings.Contains(body, "aplicația de autentificare") {
		t.Fatalf("2FA step not shown: %d", code)
	}
	if code, _ := ion2.get("/"); code != 200 {
		t.Fatal()
	}
	if _, body := ion2.get("/"); strings.Contains(body, "al-meu.ro") {
		t.Fatal("logged in without code")
	}
	ion2.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	// The code used to confirm cannot be replayed.
	e.srv.Auth.Now = func() time.Time { return t0 }
	if code, _ := ion2.post("/login/2fa", url.Values{"code": {auth.TOTPCode(secret, t0)}}); code != 401 {
		t.Fatalf("replayed code accepted: %d", code)
	}
	t1 := t0.Add(30 * time.Second)
	e.srv.Auth.Now = func() time.Time { return t1 }
	if code, body := ion2.post("/login/2fa", url.Values{"code": {auth.TOTPCode(secret, t1)}}); code != 200 || !strings.Contains(body, "al-meu.ro") {
		t.Fatalf("TOTP login: %d", code)
	}
	// A recovery code works once.
	ion3 := e.as()
	ion3.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	if code, body := ion3.post("/login/2fa", url.Values{"code": {recovery[0]}}); code != 200 || !strings.Contains(body, "al-meu.ro") {
		t.Fatalf("recovery login: %d", code)
	}
	ion4 := e.as()
	ion4.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	if code, _ := ion4.post("/login/2fa", url.Values{"code": {recovery[0]}}); code != 401 {
		t.Fatal("recovery code reused")
	}

	// Admin: audit log, reset 2FA, guard rails.
	_, body = e.get("/users")
	for _, want := range []string{"/sites/1/db", "/account/totp-confirm", "ion"} {
		if !strings.Contains(body, want) {
			t.Fatalf("audit lacks %q", want)
		}
	}
	if strings.Contains(body, "parola-ion-123") {
		t.Fatal("password in audit")
	}
	if _, body := e.post("/users/1/delete", url.Values{}); !strings.Contains(body, "propriul cont") {
		t.Fatalf("self delete: %s", body)
	}
	e.post("/users/2/reset2fa", url.Values{})
	ion5 := e.as()
	if code, body := ion5.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}}); code != 200 || !strings.Contains(body, "al-meu.ro") {
		t.Fatalf("login after 2FA reset: %d", code)
	}
	// Password change by the user ends other sessions.
	ion5.get("/account")
	if _, body := ion5.post("/account/password", url.Values{"current": {"parola-ion-123"}, "new": {"parola-noua-456"}}); !strings.Contains(body, "Parola a fost schimbată") {
		t.Fatalf("change password: %s", body)
	}
	if _, body := ion2.get("/"); strings.Contains(body, "al-meu.ro") {
		t.Fatal("old session survived password change")
	}
	if _, body := ion5.get("/"); !strings.Contains(body, "al-meu.ro") {
		t.Fatal("current session ended by own password change")
	}
	if _, body := e.post("/users/2/delete", url.Values{}); !strings.Contains(body, "a fost șters") {
		t.Fatalf("delete user: %s", body)
	}
}

func TestPostgresDatabases(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"pg.ro"}, "kind": {"php"}})

	// Without PostgreSQL the engine choice is hidden and refused.
	if _, body := e.get("/sites/1"); strings.Contains(body, `name="engine"`) {
		t.Fatal("engine select shown without PostgreSQL")
	}
	if _, body := e.post("/sites/1/db", url.Values{"name": {"app"}, "engine": {"postgres"}}); !strings.Contains(body, "PostgreSQL") {
		t.Fatalf("postgres db without PostgreSQL: %s", body)
	}
	if len(e.db.created) != 0 {
		t.Fatal("mariadb used for a postgres request")
	}

	pg := &fakeDB{}
	e.srv.Sites.PG = pg
	if _, body := e.get("/sites/1"); !strings.Contains(body, `name="engine"`) {
		t.Fatal("engine select missing")
	}
	_, body := e.post("/sites/1/db", url.Values{"name": {"app"}, "engine": {"postgres"}})
	if !strings.Contains(body, "pg_ro_app") || !strings.Contains(body, "5432") {
		t.Fatalf("postgres db create: %s", body)
	}
	if strings.Join(pg.created, ",") != "pg_ro_app" || len(e.db.created) != 0 {
		t.Fatalf("pg=%v mariadb=%v", pg.created, e.db.created)
	}
	if _, body := e.post("/sites/1/db", url.Values{"name": {"x"}, "engine": {"oracle"}}); !strings.Contains(body, "necunoscut") {
		t.Fatal("unknown engine accepted")
	}
	e.post("/sites/1/db", url.Values{"name": {"wp"}})
	if strings.Join(e.db.created, ",") != "pg_ro_wp" {
		t.Fatalf("mariadb created %v", e.db.created)
	}
	if !e.srv.Sites.ServiceNeeds()["postgres"] {
		t.Fatal("postgres not needed with a postgres database")
	}
	dbs, _ := e.srv.Store.Databases(1)
	for _, d := range dbs {
		if d.IsPostgres() {
			e.post(fmt.Sprintf("/sites/1/db/%d/delete", d.ID), url.Values{})
		}
	}
	if strings.Join(pg.dropped, ",") != "pg_ro_app" || len(e.db.dropped) != 0 {
		t.Fatalf("drop pg=%v mariadb=%v", pg.dropped, e.db.dropped)
	}
	if e.srv.Sites.ServiceNeeds()["postgres"] {
		t.Fatal("postgres still needed")
	}
}
