package ols

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestShieldRender(t *testing.T) {
	r := newRenderer(t)
	r.ShieldLog = "/var/log/hpanel-web/access.log"
	rules := ShieldRules{Trusted: []string{"173.245.48.0/20", "2400:cb00::/32"}, Deny: []string{"203.0.113.9", "2001:db8:1::/64"}, HideFiles: true}
	r.Shield = func() ShieldRules { return rules }
	sites := []Site{{Domain: "a.ro", Slug: "a_ro", Kind: "php"}, {Domain: "app.ro", Slug: "app_ro", Kind: "node", Upstream: "127.0.0.1:20001"}}
	if err := r.RenderAll(sites); err != nil {
		t.Fatal(err)
	}
	main := read(t, filepath.Join(r.ConfDir, "main.conf"))
	for _, want := range []string{"useIpInProxyHeader        2", "ALL, 173.245.48.0/20T, 2400:cb00::/32T", "deny                    203.0.113.9, 2001:db8:1::/64"} {
		if !strings.Contains(main, want) {
			t.Errorf("main.conf lacks %q", want)
		}
	}
	php, app := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf")), read(t, filepath.Join(r.ConfDir, "vhosts", "site_app_ro.conf"))
	for name, v := range map[string]string{"php": php, "app": app, "panel": read(t, filepath.Join(r.ConfDir, "vhosts", "hpanel.conf"))} {
		if !strings.Contains(v, "accesslog /var/log/hpanel-web/access.log") || !strings.Contains(v, ShieldLogFormat) {
			t.Errorf("%s: no shield log", name)
		}
	}
	// Dumps are refused only where OLS serves files itself.
	if !strings.Contains(php, `\.(env|git`) || !strings.Contains(php, `\.(sql|`) || !strings.Contains(app, `\.(env|git`) || strings.Contains(app, `\.(sql|`) {
		t.Error("hidden files")
	}

	rules.HideFiles = false
	if err := r.RenderAll(sites); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf")), `\.(env|git`) {
		t.Error("files hidden although off")
	}

	// A value that is not an address never reaches the web server.
	rules.Deny = []string{"1.2.3.4\n}\nuser root"}
	if r.RenderAll(sites) == nil {
		t.Error("broken deny list accepted")
	}
}

func TestPrepareDropsStockACL(t *testing.T) {
	in := "user nobody\naccessControl  {\n  allow                   ALL\n  deny\n}\nmodule cache {\n}\n"
	out := PrepareServerConfig(in, "hpsites", "/x/main.conf")
	if strings.Contains(out, "accessControl") || strings.Contains(out, "allow") || !strings.Contains(out, "module cache {") {
		t.Fatalf("got:\n%s", out)
	}
}

func TestPathRe(t *testing.T) {
	if got := pathRe("a b/x{}\n].json"); got != "/+a.b/+x.....json" {
		t.Fatal(got)
	}
}
