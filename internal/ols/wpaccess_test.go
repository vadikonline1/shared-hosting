package ols

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderWPAccess(t *testing.T) {
	r := newRenderer(t)
	os.MkdirAll(r.ConfDir, 0o750)
	s := []Site{{Domain: "a.ro", Slug: "a_ro", Kind: "php", WPAllow: []string{"203.0.113.7/32", "2001:db8::/64"}, WPXMLRPC: true},
		{Domain: "b.ro", Slug: "b_ro", Kind: "php"}}
	if err := r.RenderAll(s); err != nil {
		t.Fatal(err)
	}
	a := read(t, filepath.Join(r.ConfDir, "vhosts", "site_a_ro.conf"))
	for p, open := range map[string]bool{"/wp-login.php": false, "/wp-admin/": false, "/xmlrpc.php": false, "/wp-admin/admin-ajax.php": true, "/wp-admin/css/": true} {
		_, c, ok := strings.Cut(a, "context "+p+" {")
		c, _, _ = strings.Cut(c, "\n}")
		if want := map[bool]string{true: "ALL\n", false: "203.0.113.7/32, 2001:db8::/64\n    deny                  ALL\n"}[open]; !ok || !strings.Contains(c, "allow                 "+want) {
			t.Errorf("%s: %s", p, c)
		}
	}
	if b := read(t, filepath.Join(r.ConfDir, "vhosts", "site_b_ro.conf")); strings.Contains(b, "wp-login") || strings.Contains(b, "accessControl") {
		t.Errorf("a site without a list:\n%s", b)
	}
	for _, bad := range []string{"1.2.3.4\n}", "x y", "ALL }"} {
		s[0].WPAllow = []string{bad}
		if r.RenderAll(s) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
