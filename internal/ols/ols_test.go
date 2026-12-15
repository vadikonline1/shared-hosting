package ols

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newRenderer(t *testing.T) *Renderer {
	d := t.TempDir()
	return &Renderer{
		ConfDir: filepath.Join(d, "conf"), SitesRoot: "/home/hpsites", ChallengeDir: "/srv/hpanel/acme/.well-known/acme-challenge",
		SSLDir: filepath.Join(d, "ssl"), PanelHost: "panel.host.ro", PanelUpstream: "127.0.0.1:8090",
		PHPBinary: "/usr/local/lsws/lsphp85/bin/lsphp", DefaultCert: "/d/cert.pem", DefaultKey: "/d/key.pem",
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
