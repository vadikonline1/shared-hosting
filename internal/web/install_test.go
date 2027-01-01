package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func (e *env) install(v url.Values) string {
	_, body := e.post("/sites/1/install", v)
	return body
}

func (e *env) siteOn(domain string) *store.Site {
	list, _ := e.srv.Store.Sites()
	for i := range list {
		if list[i].Domain == domain {
			return &list[i]
		}
	}
	return nil
}

func TestInstallOnSubdomain(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"firma.ro"}, "kind": {"php"}})
	hash, _ := auth.HashPassword("client password 1")
	uid, _ := e.srv.Store.CreateUser("ion", hash, store.RoleClient)
	e.srv.Store.SetUserSites(uid, []int64{1})

	if _, body := e.get("/sites/1/install?kind=opencloud"); !strings.Contains(body, `value="opencloud" checked`) || strings.Contains(body, `value="php" checked`) || !strings.Contains(body, `<option value="firma.ro">`) {
		t.Fatal(body)
	}
	if b := e.install(url.Values{"kind": {"opencloud"}}); !strings.Contains(b, "scrie numele subdomeniului") {
		t.Fatal("no name needed")
	}
	// New: leads straight to OpenCloud's settings, and the menu of the domain too.
	if b := e.install(url.Values{"kind": {"opencloud"}, "name": {"cloud"}, "parent": {"firma.ro"}}); !strings.Contains(b, "Instalează OpenCloud") {
		t.Fatal(b)
	}
	c := e.siteOn("cloud.firma.ro")
	if c == nil || c.CMS != "opencloud" || c.PanelAlias || !e.srv.Store.CanAccess(uid, c.ID) {
		t.Fatalf("%+v", c)
	}
	if _, body := e.get("/sites/1"); strings.Count(body, `href="/sites/2/opencloud"`) != 2 {
		t.Error("OpenCloud is not in the menu and the list of the domain")
	}

	// A subdomain that exists already, with nothing on it.
	e.post("/sites/subdomain", url.Values{"name": {"app"}, "parent": {"firma.ro"}})
	if b := e.install(url.Values{"kind": {"proxy"}, "host": {"app.firma.ro"}, "upstream": {"bad upstream"}}); strings.Contains(b, "e gata") {
		t.Fatal(b)
	}
	if hs, _ := e.srv.Store.SiteHosts(1); len(hs) != 1 {
		t.Fatal("the subdomain was lost")
	}
	// Create fails after the subdomain left the site: it comes back.
	os.MkdirAll(filepath.Join(e.root, "app.firma.ro"), 0o755)
	if b := e.install(url.Values{"kind": {"proxy"}, "host": {"app.firma.ro"}, "upstream": {"127.0.0.1:3000"}}); !strings.Contains(b, "există deja") {
		t.Fatal(b)
	}
	if hs, _ := e.srv.Store.SiteHosts(1); len(hs) != 1 || e.siteOn("app.firma.ro") != nil || e.read("firma.ro/public_html/app.firma.ro/index.html") == "" {
		t.Fatal("the subdomain did not come back")
	}
	os.Remove(filepath.Join(e.root, "app.firma.ro"))
	if b := e.install(url.Values{"kind": {"proxy"}, "host": {"app.firma.ro"}, "upstream": {"127.0.0.1:3000"}}); !strings.Contains(b, "app.firma.ro e gata") {
		t.Fatal(b)
	}
	if hs, _ := e.srv.Store.SiteHosts(1); len(hs) != 0 || e.siteOn("app.firma.ro").Upstream != "127.0.0.1:3000" {
		t.Fatal("not moved to its own site")
	}

	// Files are never lost.
	e.post("/sites/subdomain", url.Values{"name": {"plin"}, "parent": {"firma.ro"}})
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/plin.firma.ro/a.php"}, "content": {"x"}})
	if _, b := e.get("/sites/1/install"); !strings.Contains(b, `<option value="plin.firma.ro" disabled>`) {
		t.Error("offered although it has files")
	}
	if b := e.install(url.Values{"kind": {"opencloud"}, "host": {"plin.firma.ro"}}); !strings.Contains(b, "are deja fișiere") || e.read("firma.ro/public_html/plin.firma.ro/a.php") != "x" {
		t.Fatal(b)
	}

	// Clients: only what stays in their site.
	e.post("/logout", url.Values{})
	e.post("/login", url.Values{"username": {"ion"}, "password": {"client password 1"}})
	if _, b := e.get("/sites/1/install"); strings.Contains(b, `value="opencloud"`) || !strings.Contains(b, `value="static"`) {
		t.Error("kinds offered to a client")
	}
	if b := e.install(url.Values{"kind": {"proxy"}, "name": {"x"}, "parent": {"firma.ro"}, "upstream": {"127.0.0.1:22"}}); !strings.Contains(b, "doar administratorul") || e.siteOn("x.firma.ro") != nil {
		t.Fatal(b)
	}
	if b := e.install(url.Values{"kind": {"proxy"}, "host": {"firma.ro"}, "upstream": {"127.0.0.1:22"}}); !strings.Contains(b, "doar administratorul") || e.site1().Kind != "php" {
		t.Fatal(b)
	}
	if b := e.install(url.Values{"kind": {"static"}, "name": {"x"}, "parent": {"firma.ro"}}); !strings.Contains(b, "Subdomeniu creat: x.firma.ro") {
		t.Fatal(b)
	}
}

func TestInstallOnMainDomain(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"firma.ro"}, "kind": {"php"}, "panel_alias": {"1"}})
	e.post("/sites/subdomain", url.Values{"name": {"blog"}, "parent": {"firma.ro"}})
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/blog.firma.ro/a.php"}, "content": {"x"}})
	v := url.Values{"kind": {"opencloud"}, "host": {"firma.ro"}}
	if b := e.install(v); !strings.Contains(b, "n-ar mai rula PHP") || e.site1().Kind != "php" {
		t.Fatal(b)
	}
	e.post("/sites/1/hosts/1/delete", url.Values{"files": {"1"}})
	if b := e.install(v); !strings.Contains(b, "Instalează OpenCloud") {
		t.Fatal(b)
	}
	s := e.site1()
	if s.Kind != "docker" || s.CMS != "opencloud" || s.HostPort == 0 || s.PHPVersion != "" || !s.PanelAlias {
		t.Fatalf("%+v", s)
	}
	if c := e.conff("vhosts/site_firma_ro.conf"); strings.Contains(c, "lsphp") {
		t.Fatalf("%s", c)
	}
	if b := e.install(url.Values{"kind": {"php"}, "host": {"firma.ro"}}); !strings.Contains(b, "rulează deja o aplicație") {
		t.Fatal(b)
	}
}

func TestInstallNodeOnMainDomain(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"firma.ro"}, "kind": {"static"}})
	if b := e.install(url.Values{"kind": {"node"}, "node_version": {"24"}, "host": {"firma.ro"}}); !strings.Contains(b, "firma.ro e gata") {
		t.Fatal(b)
	}
	if s := e.site1(); s.Kind != "node" || !e.apps.running["hpapp-firma_ro"] || e.read("firma.ro/app/index.js") == "" {
		t.Fatalf("%+v %v", s, e.apps.running)
	}
}

// A subdomain that gets a site of its own stays in its domain's DNS, in
// Cloudflare and in the zone served from here.
func TestInstallSubdomainDNS(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.get("/settings")
	e.post("/settings", url.Values{"section": {"cloudflare"}, "cf_token": {"tok-1234567890"}})
	e.post("/sites", url.Values{"domain": {"multi.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	d := t.TempDir()
	e.srv.Sites.LocalDNS = &dnszone.Writer{Dir: filepath.Join(d, "zones"), Trigger: filepath.Join(d, "dns-reload")}
	e.post("/sites/1/dns/local", url.Values{"on": {"1"}})
	e.post("/sites/subdomain", url.Values{"name": {"old"}, "parent": {"multi.ro"}})
	e.install(url.Values{"kind": {"opencloud"}, "host": {"old.multi.ro"}})
	e.install(url.Values{"kind": {"opencloud"}, "name": {"cloud"}, "parent": {"multi.ro"}})
	zone, _ := os.ReadFile(filepath.Join(d, "zones", "multi.ro.zone"))
	for _, n := range []string{"old.multi.ro", "cloud.multi.ro"} {
		if s := e.siteOn(n); s == nil || s.CFZone == "" || e.dns.records[n] != "203.0.113.7" {
			t.Errorf("%s: %+v %v", n, s, e.dns.records)
		}
		if strings.Count(string(zone), "\n"+n+".\t3600\tIN\tA\t203.0.113.7") != 1 {
			t.Errorf("%s is not in the zone:\n%s", n, zone)
		}
	}
}

func TestInstallLaravelOnSubdomain(t *testing.T) {
	l := newLaravelEnv(t)
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	if b := l.install(url.Values{"kind": {"laravel"}, "name": {"api"}, "parent": {"app.ro"}}); !strings.Contains(b, "Instalarea a pornit pe api.app.ro") {
		t.Fatal(b)
	}
	if b := l.wait(); !strings.Contains(b, "Instalarea Laravel în api.app.ro: gata") {
		t.Fatal(b)
	}
	if hs, _ := l.srv.Store.SiteHosts(1); len(hs) != 1 || hs[0].WebDir != "public" {
		t.Fatalf("%+v", hs)
	}
}
