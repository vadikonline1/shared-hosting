package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecrets(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	site := filepath.Join(e.root, "shop.ro")
	if fi, err := os.Stat(filepath.Join(site, "private_html")); err != nil || fi.Mode().Perm() != 0o770 {
		t.Fatal("private_html", err)
	}
	conf, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_shop_ro.conf"))
	if !strings.Contains(string(conf), `id_(rsa|`) {
		t.Fatalf("no rule for secrets:\n%s", conf)
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(site, p))
		return string(b)
	}
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/shop.ro/.env"}, "content": {"PASS=x"}})
	fi, err := os.Lstat(filepath.Join(site, "public_html/shop.ro/.env"))
	if err != nil || fi.Mode()&os.ModeSymlink == 0 || read("public_html/shop.ro/.env") != "PASS=x" || read("private_html/din_public/shop.ro/.env") != "PASS=x" {
		t.Fatal("not moved", err)
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "protejat") || !strings.Contains(body, "variabile de mediu") {
		t.Fatal("not listed")
	}
	// Without a user per site the link itself is refused.
	conf, _ = os.ReadFile(filepath.Join(e.conf, "vhosts", "site_shop_ro.conf"))
	if !strings.Contains(string(conf), "RewriteCond %{REQUEST_URI} ^/+.env$") {
		t.Fatalf("link not refused:\n%s", conf)
	}
	// Put back: stays, also after another round, until protected again.
	e.post("/sites/1/secrets/unmove", url.Values{"path": {"shop.ro/.env"}})
	e.post("/sites/1/secrets/scan", url.Values{})
	if fi, _ := os.Lstat(filepath.Join(site, "public_html/shop.ro/.env")); fi == nil || !fi.Mode().IsRegular() {
		t.Fatal("not put back")
	}
	e.post("/sites/1/secrets/protect", url.Values{"path": {"shop.ro/.env"}})
	if fi, _ := os.Lstat(filepath.Join(site, "public_html/shop.ro/.env")); fi == nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("not protected again")
	}
	if _, body := e.post("/sites/1/secrets/unmove", url.Values{"path": {"../logs/x"}}); !strings.Contains(body, "nu există") {
		t.Fatal("unknown path accepted")
	}
	// Off: nothing moves and the rule goes away.
	e.post("/sites/1/secrets/auto", url.Values{"on": {"0"}})
	os.WriteFile(filepath.Join(site, "public_html/shop.ro/b.env"), []byte("x"), 0o644)
	e.post("/sites/1/secrets/scan", url.Values{})
	if fi, _ := os.Lstat(filepath.Join(site, "public_html/shop.ro/b.env")); !fi.Mode().IsRegular() {
		t.Fatal("moved while off")
	}
	conf, _ = os.ReadFile(filepath.Join(e.conf, "vhosts", "site_shop_ro.conf"))
	if strings.Contains(string(conf), `id_(rsa|`) {
		t.Fatal("rule still there")
	}
	e.post("/sites/1/secrets/auto", url.Values{"on": {"1"}})
	if fi, _ := os.Lstat(filepath.Join(site, "public_html/shop.ro/b.env")); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("not moved after turning on")
	}
}

func TestPrivateMount(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"node.ro"}, "kind": {"node"}, "node_version": {"22"}})
	found := false
	for _, s := range e.apps.specs {
		for _, b := range s.Binds {
			found = found || strings.HasSuffix(b, "node.ro/private_html:/private_html:ro")
		}
	}
	if !found {
		t.Fatalf("not mounted: %+v", e.apps.specs)
	}
}
