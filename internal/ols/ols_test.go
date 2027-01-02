package ols

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/pagecache"
)

func newRenderer(t *testing.T) *Renderer {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "cert.pem"), []byte("c"), 0o600)
	os.WriteFile(filepath.Join(d, "key.pem"), []byte("k"), 0o600)
	return &Renderer{
		ConfDir: filepath.Join(d, "conf"), SitesRoot: "/home/hpsites", ChallengeDir: "/srv/hpanel/acme/.well-known/acme-challenge",
		SSLDir: filepath.Join(d, "ssl"), PanelHost: "panel.host.ro", PanelUpstream: "127.0.0.1:8090",
		PHPBinary: "/usr/local/lsws/lsphp85/bin/lsphp", DefaultCert: filepath.Join(d, "cert.pem"), DefaultKey: filepath.Join(d, "key.pem"),
		ReloadTrigger: filepath.Join(d, "reload"),
	}
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRenderAll(t *testing.T) {
	r := newRenderer(t)
	if err := os.MkdirAll(r.ConfDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sites := []Site{
		{Domain: "a.ro", Slug: "a_ro", Kind: "php", PanelAlias: true, SSL: true},
		{Domain: "b.ro", Slug: "b_ro", Kind: "static"},
		{Domain: "app.ro", Slug: "app_ro", Kind: "node", Upstream: "127.0.0.1:20001"},
	}
	c, k := r.CertPaths("a.ro")
	os.MkdirAll(filepath.Dir(c), 0o700)
	os.WriteFile(c, []byte("c"), 0o600)
	os.WriteFile(k, []byte("k"), 0o600)
	if err := r.RenderAll(sites); err != nil {
		t.Fatal(err)
	}
	main := read(t, filepath.Join(r.ConfDir, "main.conf"))
	for _, want := range []string{
		"virtualhost site_a_ro", "virtualhost site_b_ro", "virtualhost panel_a_ro", "virtualhost hpanel",
		"map                     site_a_ro a.ro, www.a.ro",
		"map                     panel_a_ro panel.a.ro, admin.a.ro",
		"map                     hpanel panel.host.ro, *",
	} {
		if !strings.Contains(main, want) {
			t.Errorf("main.conf lacks %q", want)
		}
	}
	// b.ro has no certificate: it must not be mapped on the HTTPS listener.
	https := main[strings.Index(main, "listener hpanel_https"):]
	if strings.Contains(https, "site_b_ro") {
		t.Error("site without SSL mapped on :443")
	}
	if !strings.Contains(https, "site_a_ro") {
		t.Error("site with SSL missing on :443")
	}

	php := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf"))
	for _, want := range []string{`open_basedir "/home/hpsites/a.ro/:/tmp/"`, "path                    /usr/local/lsws/lsphp85/bin/lsphp", "vhssl", "RewriteRule"} {
		if !strings.Contains(php, want) {
			t.Errorf("php vhost lacks %q", want)
		}
	}
	static := read(t, filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf"))
	if strings.Contains(static, "lsapi") || strings.Contains(static, "vhssl") {
		t.Error("static vhost has PHP handler or SSL block")
	}

	app := read(t, filepath.Join(r.ConfDir, "vhosts", "site_app_ro.conf"))
	for _, want := range []string{"extprocessor app_app_ro", "address                 127.0.0.1:20001", "handler                 app_app_ro", "websocket / {"} {
		if !strings.Contains(app, want) {
			t.Errorf("app vhost lacks %q", want)
		}
	}
	if strings.Contains(app, "lsapi") || strings.Contains(app, "indexFiles") {
		t.Error("app vhost has PHP handler or index")
	}

	// Removing a site removes its vhost files.
	if err := r.RenderAll(sites[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf")); !os.IsNotExist(err) {
		t.Error("stale vhost not removed")
	}
}

func TestReload(t *testing.T) {
	r := newRenderer(t)
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	if read(t, r.ReloadTrigger) == "" {
		t.Error("trigger not written")
	}
}

func TestValidateRejects(t *testing.T) {
	r := newRenderer(t)
	os.MkdirAll(r.ConfDir, 0o750)
	good := []Site{{Domain: "a.ro", Slug: "a_ro", Kind: "php"}}
	if err := r.RenderAll(good); err != nil {
		t.Fatal(err)
	}
	before := read(t, filepath.Join(r.ConfDir, "main.conf"))

	// A value that would break out of its directive is refused, and nothing
	// is written.
	bad := []Site{{Domain: "a.ro", Slug: "a_ro", Kind: "proxy", Upstream: "127.0.0.1:1\n}\nlistener evil {"}}
	if err := r.RenderAll(bad); err == nil {
		t.Fatal("broken config accepted")
	}
	if read(t, filepath.Join(r.ConfDir, "main.conf")) != before {
		t.Fatal("main.conf changed after a failed render")
	}
	if v := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf")); strings.Contains(v, "evil") {
		t.Fatal("vhost written")
	}

	// SSL without a certificate: served on HTTP only, no error.
	if err := r.RenderAll([]Site{{Domain: "b.ro", Slug: "b_ro", Kind: "static", SSL: true}}); err != nil {
		t.Fatal(err)
	}
	if v := read(t, filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf")); strings.Contains(v, "vhssl") {
		t.Fatal("vhssl without certificate")
	}

	for name, conf := range map[string]string{
		"unbalanced": "listener x {\n  address *:80\n",
		"stray":      "}\n",
		"heredoc":    "rules <<<END_rules\nx\n",
		"bad map":    "virtualhost v {\n  configFile /x/v.conf\n}\nlistener l {\n  map nope a.ro\n}\n",
		"bad host":   "listener l {\n  map v a.ro;evil\n}\nvirtualhost v {\n  configFile /x/v.conf\n}\n",
		"control":    "listener l {\n  address *:80\x00\n}\n",
	} {
		if err := Validate(conf, map[string]string{"v.conf": ""}, "/x"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := Validate("virtualhost v {\n  configFile /x/v.conf\n}\n", map[string]string{"v.conf": "context / {\n  handler missing\n}\n"}, "/x"); err == nil {
		t.Error("handler to undefined extprocessor accepted")
	}
}

func TestRenderWebmailWithoutPanelAlias(t *testing.T) {
	r := newRenderer(t)
	r.WebmailRoot, r.WebmailData, r.WebmailUser = "/opt/webmail", "/var/lib/webmail", "hpwebmail"
	if err := r.RenderAll([]Site{{Domain: "a.ro", Slug: "a", Kind: "static", Webmail: true}, {Domain: "b.ro", Slug: "b", Kind: "static"}}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(r.ConfDir, "vhosts", "webmail_a.conf"))
	if err != nil || !strings.Contains(string(b), "snappymail") {
		t.Fatalf("webmail vhost: %v", err)
	}
	for _, n := range []string{"webmail_b", "panel_a"} {
		if _, err := os.Stat(filepath.Join(r.ConfDir, "vhosts", n+".conf")); err == nil {
			t.Errorf("unexpected vhost %s", n)
		}
	}
}

func TestRenderWebmail(t *testing.T) {
	r := newRenderer(t)
	r.WebmailRoot, r.WebmailData, r.WebmailUser = "/opt/hpanel/webmail", "/var/lib/hpwebmail", "hpwebmail"
	sites := []Site{
		{Domain: "a.ro", Slug: "a_ro", Kind: "php", PanelAlias: true},
		{Domain: "b.ro", Slug: "b_ro", Kind: "php"},
	}
	if err := r.RenderAll(sites); err != nil {
		t.Fatal(err)
	}
	main := read(t, filepath.Join(r.ConfDir, "main.conf"))
	for _, want := range []string{
		"extprocessor hpanel_webmail_php {", "extUser                 hpwebmail",
		"virtualhost webmail {", "vhRoot                  /opt/hpanel/webmail",
		"map                     webmail webmail.panel.host.ro",
		"map                     webmail_a_ro webmail.a.ro",
	} {
		if !strings.Contains(main, want) {
			t.Errorf("main.conf lacks %q", want)
		}
	}
	if strings.Contains(main, "webmail.b.ro") {
		t.Error("webmail.b.ro mapped without panel aliases")
	}
	wm := read(t, filepath.Join(r.ConfDir, "vhosts", "webmail.conf"))
	for _, want := range []string{"docRoot                   $VH_ROOT/snappymail",
		"add                     lsapi:hpanel_webmail_php php", `upload_tmp_dir "/var/lib/hpwebmail/temp"`,
		`open_basedir "/opt/hpanel/webmail/:/var/lib/hpwebmail/"`, "!^/snappymail/v/[0-9.]+/(static|themes)/", r.DefaultCert} {
		if !strings.Contains(wm, want) {
			t.Errorf("webmail.conf lacks %q", want)
		}
	}
	// Site PHP never runs as the webmail user.
	if strings.Contains(read(t, filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf")), "hpwebmail") {
		t.Error("site vhost mentions hpwebmail")
	}

	// Off: nothing of it is rendered and old files are removed.
	r.WebmailRoot = ""
	if err := r.RenderAll(sites); err != nil {
		t.Fatal(err)
	}
	if main := read(t, filepath.Join(r.ConfDir, "main.conf")); strings.Contains(main, "webmail") {
		t.Error("webmail still in main.conf when off")
	}
	if _, err := os.Stat(filepath.Join(r.ConfDir, "vhosts", "webmail.conf")); err == nil {
		t.Error("webmail.conf left behind")
	}
}

func TestValidateServerProcessor(t *testing.T) {
	vh := "docRoot x\nscripthandler {\n  add lsapi:srv php\n}\n"
	if err := Validate("virtualhost v {\n  configFile /d/v.conf\n}\n", map[string]string{"v.conf": vh}, "/d"); err == nil {
		t.Error("handler to an undefined processor accepted")
	}
	main := "extprocessor srv {\n  type lsapi\n}\nvirtualhost v {\n  configFile /d/v.conf\n}\n"
	if err := Validate(main, map[string]string{"v.conf": vh}, "/d"); err != nil {
		t.Errorf("server-level processor rejected: %v", err)
	}
}

func TestRenderSuspended(t *testing.T) {
	r := newRenderer(t)
	r.SuspendedDir = filepath.Join(t.TempDir(), "suspended")
	sites := []Site{{Domain: "a.ro", Slug: "a_ro", Kind: "php", Suspended: true}}
	if err := r.RenderAll(sites); err != nil {
		t.Fatal(err)
	}
	vh := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf"))
	for _, want := range []string{"docRoot                   " + r.SuspendedDir, "RewriteRule ^ - [R=503,L]", "errorpage 503", "autoLoadHtaccess        0"} {
		if !strings.Contains(vh, want) {
			t.Errorf("suspended vhost lacks %q", want)
		}
	}
	if strings.Contains(vh, "lsphp") {
		t.Error("suspended site still runs PHP")
	}
	page := read(t, filepath.Join(r.SuspendedDir, "index.html"))
	if !strings.Contains(page, "Site suspendat temporar") || strings.Contains(page, "<script") || strings.Contains(page, "://") {
		t.Error("the page is not the one meant for visitors")
	}

	// Restart changes the LSAPI socket (fresh lsphp process).
	a := Site{Domain: "a.ro", Slug: "a_ro", Kind: "php"}
	b := a
	b.Restart = 1
	if a.PHPKey() == b.PHPKey() {
		t.Error("restart does not change the PHP key")
	}
}

func TestRenderPhpMyAdmin(t *testing.T) {
	r := newRenderer(t)
	if err := r.RenderAll(nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(r.ConfDir, "main.conf")), "pma") {
		t.Fatal("phpMyAdmin rendered when off")
	}
	r.PMARoot, r.PMAData, r.PMAUser, r.PMAListen = "/opt/hpanel/phpmyadmin", "/var/lib/hppma", "hppma", "127.0.0.1:887"
	if err := r.RenderAll(nil); err != nil {
		t.Fatal(err)
	}
	main := read(t, filepath.Join(r.ConfDir, "main.conf"))
	for _, want := range []string{"listener hpanel_pma {", "address                 127.0.0.1:887", "map                     phpmyadmin *", "extUser                 hppma", "persistConn             0"} {
		if !strings.Contains(main, want) {
			t.Errorf("main.conf lacks %q", want)
		}
	}
	if panel := read(t, filepath.Join(r.ConfDir, "vhosts", "hpanel.conf")); !strings.Contains(panel, "context /dbadmin/ {") || !strings.Contains(panel, "websocket /dbadmin/ {") {
		t.Error("/dbadmin/ needs a proxy context and a websocket")
	}
	// Reachable only on loopback.
	if strings.Count(main, "phpmyadmin *") != 1 {
		t.Error("phpMyAdmin mapped on a public listener")
	}
}

func TestRenderPython(t *testing.T) {
	r := newRenderer(t)
	if err := r.RenderAll([]Site{
		{Domain: "py.ro", Slug: "py_ro", Kind: "python", Upstream: "127.0.0.1:20001", StaticDir: "staticfiles", MediaDir: "web/media"},
		{Domain: "rs.ro", Slug: "rs_ro", Kind: "rust", Upstream: "127.0.0.1:20002", StaticDir: "assets"},
		{Domain: "a.ro", Slug: "a_ro", Kind: "php"},
	}); err != nil {
		t.Fatal(err)
	}
	rs := read(t, filepath.Join(r.ConfDir, "vhosts", "site_rs_ro.conf"))
	if !strings.Contains(rs, "$VH_ROOT/app/assets/") || !strings.Contains(rs, "127.0.0.1:20002") {
		t.Errorf("Rust vhost:\n%s", rs)
	}
	vh := read(t, filepath.Join(r.ConfDir, "vhosts", "site_py_ro.conf"))
	for _, want := range []string{"context /static/ {\n  location                $VH_ROOT/app/staticfiles/", "context /media/ {\n  location                $VH_ROOT/app/web/media/", "address                 127.0.0.1:20001"} {
		if !strings.Contains(vh, want) {
			t.Errorf("vhost lacks %q", want)
		}
	}
}

// Outside PHP sites a .php file must not run through the server-wide handler.
func TestScriptsOnlyInPHPSites(t *testing.T) {
	r := newRenderer(t)
	want := map[string]string{"php": "1", "static": "0", "python": "0", "rust": "0", "proxy": "0", "node": "0", "docker": "0"}
	var sites []Site
	for k := range want {
		s := Site{Domain: k + ".ro", Slug: k + "_ro", Kind: k}
		if k != "php" && k != "static" {
			s.Upstream = "127.0.0.1:20001"
		}
		sites = append(sites, s)
	}
	if err := r.RenderAll(sites); err != nil {
		t.Fatal(err)
	}
	main := read(t, filepath.Join(r.ConfDir, "main.conf"))
	for k, on := range want {
		_, vh, _ := strings.Cut(main, "virtualhost site_"+k+"_ro {")
		vh, _, _ = strings.Cut(vh, "}")
		if !strings.Contains(vh, "enableScript            "+on+"\n") {
			t.Errorf("%s: %s", k, vh)
		}
	}
}

// Every OLS worker (one per CPU) keeps its own idle connections to PHP, and an
// idle connection holds a PHP child. With persistConn 1 and few children a
// burst leaves none free, and the following requests hang.
func TestPHPKeepsNoIdleConnections(t *testing.T) {
	r := newRenderer(t)
	r.WebmailRoot, r.WebmailData, r.WebmailUser = "/opt/hpanel/webmail", "/var/lib/hpwebmail", "hpwebmail"
	r.PMARoot, r.PMAData, r.PMAUser, r.PMAListen = "/opt/hpanel/phpmyadmin", "/var/lib/hppma", "hppma", "127.0.0.1:887"
	if err := r.RenderAll([]Site{{Domain: "a.ro", Slug: "a_ro", Kind: "php"}}); err != nil {
		t.Fatal(err)
	}
	conf := read(t, filepath.Join(r.ConfDir, "main.conf")) + read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf"))
	for _, name := range []string{"lsphp_a_ro", "hpanel_webmail_php", "hpanel_pma_php"} {
		_, block, ok := strings.Cut(conf, "extprocessor "+name+" {")
		if !ok {
			t.Errorf("no extprocessor %s", name)
			continue
		}
		block, _, _ = strings.Cut(block, "\n}")
		if f := strings.Fields(block); !strings.Contains(strings.Join(f, " "), "persistConn 0") {
			t.Errorf("%s keeps idle connections to PHP", name)
		}
		// Nor memory: LSAPI_AVOID_FORK kept every process for good.
		if !strings.Contains(block, "LSAPI_PGRP_MAX_IDLE=240") || strings.Contains(block, "LSAPI_AVOID_FORK") {
			t.Errorf("%s: PHP never stops", name)
		}
	}
}

// OLS creates the page cache's directory as root, so only plain paths pass.
func TestPageCacheStore(t *testing.T) {
	r := newRenderer(t)
	s := Site{Domain: "a.ro", Slug: "a_ro", Kind: "php"}
	for store, ok := range map[string]bool{"/var/cache/hpanel-pages/a_ro": true, "/var/cache/../../etc/x": false, "/var/cache/x\n  enableCache 1": false, "cache/a": false, "$SERVER_ROOT/x": false} {
		s.Cache = Cache{Store: store}
		if err := r.RenderAll([]Site{s}); (err == nil) != ok {
			t.Errorf("%q: %v", store, err)
		}
	}
	if v := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf")); strings.Count(v, "storagePath") != 1 || strings.Contains(v, "hpanel_cache") {
		t.Fatalf("cache off:\n%s", v)
	}
	s.Cache = Cache{Store: "/var/cache/hpanel-pages/a_ro", Rules: pagecache.Config{On: true, TTL: 300, Exclude: []string{"/a.b(c)$1"}}.Rules(), Prepend: "/srv/p/web/cache.php"}
	if err := r.RenderAll([]Site{s, {Domain: "b.ro", Slug: "b_ro", Kind: "static", Cache: s.Cache}}); err != nil {
		t.Fatal(err)
	}
	if v := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf")); !strings.Contains(v, "^/+a.b.c..1(/|$)") || strings.Index(v, "HP_CACHE:1") > strings.Index(v, "END_rules\n}") {
		t.Fatalf("cache on:\n%s", v)
	}
	if v := read(t, filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf")); strings.Contains(v, "module cache") {
		t.Fatal("static site keeps pages")
	}
}

// A site's PHP reads the site's own extensions and php.ini values; a change
// in them needs a new process, so a new socket, for that site only.
func TestPHPIniDir(t *testing.T) {
	r := newRenderer(t)
	r.WebmailRoot, r.WebmailData, r.WebmailUser = "/opt/hpanel/webmail", "/var/lib/hpwebmail", "hpwebmail"
	r.PMARoot, r.PMAData, r.PMAUser, r.PMAListen = "/opt/hpanel/phpmyadmin", "/var/lib/hppma", "hppma", "127.0.0.1:887"
	r.PHPIniDir, r.PHPIniHash = "/srv/hpanel-php/server/conf.d", "1"
	a := Site{Domain: "a.ro", Slug: "a_ro", Kind: "php", PHPIniDir: "/srv/hpanel-php/hp_a_ro/conf.d", PHPIniHash: "1"}
	b := Site{Domain: "b.ro", Slug: "b_ro", Kind: "php"}
	if err := r.RenderAll([]Site{a, b}); err != nil {
		t.Fatal(err)
	}
	main := read(t, filepath.Join(r.ConfDir, "main.conf"))
	if n := strings.Count(main, "\n  env                     PHP_INI_SCAN_DIR=/srv/hpanel-php/server/conf.d\n"); n != 2 {
		t.Errorf("webmail and phpMyAdmin: %d of 2\n%s", n, main)
	}
	if v := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf")); !strings.Contains(v, "\n  env                     PHP_INI_SCAN_DIR=/srv/hpanel-php/hp_a_ro/conf.d\n") {
		t.Errorf("site:\n%s", v)
	}
	if v := read(t, filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf")); strings.Contains(v, "PHP_INI_SCAN_DIR") {
		t.Error("a site without its own directory got one")
	}
	c := a
	c.PHPIniHash = "2"
	if a.PHPKey() == c.PHPKey() {
		t.Error("same socket after a change")
	}
	k := r.WebmailKey()
	if r.PHPIniHash = "2"; r.WebmailKey() == k {
		t.Error("same webmail socket after a change")
	}
}

func TestErrorPages(t *testing.T) {
	r := newRenderer(t)
	r.SuspendedDir = filepath.Join(t.TempDir(), "suspended")
	if err := r.RenderAll([]Site{{Domain: "a.ro", Slug: "a_ro", Kind: "static"}}); err != nil {
		t.Fatal(err)
	}
	vh := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf"))
	for _, want := range []string{"errorpage 403 {\n  url                     /_hpanel-error/403.html", "errorpage 404 {", "errorpage 503 {", "location                " + r.SuspendedDir + "/error/"} {
		if !strings.Contains(vh, want) {
			t.Errorf("vhost lacks %q", want)
		}
	}
	// The proxy contexts need the pages too, and the rules must let them pass.
	if err := r.RenderAll([]Site{{Domain: "b.ro", Slug: "b_ro", Kind: "node", Upstream: "127.0.0.1:20001", BotRules: "RewriteRule ^ - [F,L]"}}); err != nil {
		t.Fatal(err)
	}
	vh = read(t, filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf"))
	if n := strings.Count(vh, "errorpage 503 {"); n != 2 {
		t.Errorf("errorpage 503: %d times", n)
	}
	if p, f := strings.Index(vh, `RewriteRule ^/_hpanel-error/[0-9]+\.html$ - [L]`), strings.Index(vh, "[F,L]"); p < 0 || p > f {
		t.Error("the rules refuse the error page itself")
	}
	for _, p := range errorPages {
		page := read(t, filepath.Join(r.SuspendedDir, "error", fmt.Sprint(p.Code)+".html"))
		if !strings.Contains(page, "<h1>"+p.Title+"</h1>") || strings.Contains(page, "<script") || strings.Contains(page, "://") || strings.Contains(page, "{{") || strings.Contains(page, "Zgotmpl") {
			t.Errorf("%d: the page is not the one meant for visitors", p.Code)
		}
	}
}
