package web

import (
	"net/url"
	"strings"
	"testing"
)

const toHTTPS = "RewriteRule ^(.*)$ https://%{HTTP_HOST}"

// A domain added with its DNS in Cloudflare needs nothing more: it answers on
// any subdomain and gets a wildcard certificate, also behind the proxy.
func TestNewDomainIsReady(t *testing.T) {
	e := newCFEnv(t)
	e.hosts = map[string]string{"panel.host.ro": "", "ex.ro": "104.16.0.1"}
	_, body := e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"static"}, "cloudflare": {"1"}, "cf_proxied": {"1"}})
	if !mustSite(e, 1).Wildcard {
		t.Fatalf("not wildcard: %s", body)
	}
	e.want("A", "*.ex.ro", "203.0.113.7")
	if !strings.Contains(e.conff("main.conf"), "site_ex_ro ex.ro, www.ex.ro, *.ex.ro") {
		t.Fatal(e.conff("main.conf"))
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "Se emite singur, în câteva minute") {
		t.Fatal("not told")
	}
	e.settled()

	e.srv.Sites.CheckSSL(t.Context())
	e.srv.Sites.CheckSSL(t.Context())
	e.wantIssued([]string{"ex.ro", "*.ex.ro"})
	if e.ssl.opt.CloudflareToken == "" || e.certOf("site_ex_ro") != "ex.ro" {
		t.Fatalf("%+v", e.ssl.opt)
	}
	// No endless redirects, whatever Cloudflare's mode was.
	if e.cf.set["ssl"] != "full" {
		t.Fatal("SSL mode " + e.cf.set["ssl"])
	}
	c := e.conff("vhosts/site_ex_ro.conf")
	if !strings.Contains(c, "RewriteCond %{HTTP:X-Forwarded-Proto} !^https$ [NC]\nRewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\n"+toHTTPS) {
		t.Fatal(c)
	}

	// Turned off, it stays off.
	e.post("/sites/1/wildcard", url.Values{"on": {"0"}})
	e.post("/sites/1/dns", url.Values{"cf_proxied": {"1"}})
	e.sync()
	if mustSite(e, 1).Wildcard {
		t.Fatal("on again")
	}
	e.want("A", "*.ex.ro", "")
}

// A * record that is already there is somebody's: it stays, and so does the
// choice not to issue certificates automatically.
func TestNewDomainKeepsExisting(t *testing.T) {
	e := newCFEnv(t)
	e.hosts = map[string]string{"panel.host.ro": "", "ex.ro": "104.16.0.1"}
	e.cf.put("", "A", "*.ex.ro", "198.51.100.9")
	e.post("/settings", url.Values{"section": {"ssl"}, "ssl_ca": {"letsencrypt+"}})
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"static"}, "cloudflare": {"1"}})
	e.want("A", "*.ex.ro", "198.51.100.9")
	e.want("A", "ex.ro", "203.0.113.7")
	e.settled()
	e.want("A", "*.ex.ro", "198.51.100.9")
	e.srv.Sites.CheckSSL(t.Context())
	e.wantIssued()

	// A site on a subdomain doesn't take the names beside or under it.
	e.post("/sites", url.Values{"domain": {"app.ex.ro"}, "kind": {"static"}, "cloudflare": {"1"}})
	if s := mustSite(e, 2); s.Wildcard || s.CFZone != "z1" {
		t.Fatalf("%+v", s)
	}
}

// The import shows the * record before making it.
func TestImportShowsWildcard(t *testing.T) {
	e := newCFEnv(t)
	oldHosting(e)
	p, err := e.srv.Sites.PlanImport(t.Context(), "z1")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ch := range p.Changes {
		if ch.Name == "*.ex.ro" && ch.From() == "" && ch.To() == "A 203.0.113.7" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%+v", p.Changes)
	}
}
