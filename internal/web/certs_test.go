package web

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sites"
)

func (e *env) cloudflare() {
	e.get("/settings")
	e.post("/settings", url.Values{"section": {"cloudflare"}, "cf_token": {"tok-1234567890"}})
}

func (e *env) sub(name, parent string) string {
	_, body := e.post("/sites/subdomain", url.Values{"name": {name}, "parent": {parent}})
	return body
}

// certOf is the domain whose certificate a vhost uses ("" = plain HTTP).
func (e *env) certOf(vhost string) string {
	_, rest, ok := strings.Cut(e.conff("vhosts/"+vhost+".conf"), "/fullchain.pem")
	if !ok {
		return ""
	}
	c := e.conff("vhosts/" + vhost + ".conf")
	return filepath.Base(c[:len(c)-len(rest)-len("/fullchain.pem")])
}

func (e *env) wantIssued(want ...[]string) {
	e.t.Helper()
	if !slices.EqualFunc(e.ssl.names, want, slices.Equal) {
		e.t.Fatalf("issued %v\nwant %v", e.ssl.names, want)
	}
	e.ssl.names = nil
}

// Without DNS access, a subdomain is added to the domain's certificate.
func TestSubdomainJoinsCertificate(t *testing.T) {
	e := sslEnv(t)
	m, ctx := e.srv.Sites, t.Context()
	e.post("/sites/1/ssl", url.Values{})
	e.wantIssued([]string{"shop.ro", "www.shop.ro"})
	if body := e.sub("blog", "shop.ro"); !strings.Contains(body, "se emite singur") {
		t.Fatal("not told about the certificate")
	}
	m.CheckSSL(ctx)
	m.CheckSSL(ctx)
	e.wantIssued([]string{"shop.ro", "www.shop.ro", "blog.shop.ro"})
	if !e.ssl.opt.Force || e.certOf("site_shop_ro-h1") != "shop.ro" {
		t.Fatalf("%+v %q", e.ssl.opt, e.certOf("site_shop_ro-h1"))
	}
	for _, p := range []string{"/", "/sites", "/sites/1", "/settings"} {
		if code, body := e.get(p); code != 200 || !strings.Contains(body, "</html>") {
			t.Fatalf("%s: %d", p, code)
		}
	}
	// By button, before the hourly check; one whose DNS isn't here waits
	// without the good certificate being issued again.
	e.sub("a.b", "shop.ro")
	e.hosts["later.shop.ro"] = "198.51.100.9"
	e.sub("later", "shop.ro")
	e.post("/sites/1/hosts/2/ssl", url.Values{})
	e.wantIssued([]string{"shop.ro", "www.shop.ro", "a.b.shop.ro", "blog.shop.ro"})
	m.CheckSSL(ctx)
	e.wantIssued()

	// The domain is elsewhere, only the subdomain is here: its own.
	e.post("/sites", url.Values{"domain": {"far.ro"}, "kind": {"static"}})
	e.hosts["far.ro"] = "198.51.100.1"
	e.sub("app", "far.ro")
	m.CheckSSL(ctx)
	e.wantIssued([]string{"app.far.ro"})
	if e.certOf("site_far_ro-h4") != "app.far.ro" || e.certOf("site_far_ro") != "" {
		t.Fatal("wrong certificate")
	}
	// It moves here: one certificate for both, the old one is dropped.
	delete(e.hosts, "far.ro")
	m.CheckSSL(ctx)
	m.CheckSSL(ctx)
	e.wantIssued([]string{"far.ro", "www.far.ro", "app.far.ro"})
	if e.certOf("site_far_ro-h4") != "far.ro" || !slices.Contains(e.ssl.forgot, "app.far.ro") {
		t.Fatal("own certificate kept")
	}
}

func TestWildcardCertificate(t *testing.T) {
	e := sslEnv(t)
	m, ctx := e.srv.Sites, t.Context()
	e.cloudflare()
	e.dns.noZone = []string{"shop.ro"}
	e.post("/sites", url.Values{"domain": {"multi.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	e.sub("a.b", "multi.ro")
	if _, body := e.post("/sites/2/ssl", url.Values{}); !strings.Contains(body, "wildcard emis") {
		t.Fatal("wildcard not reported")
	}
	// *. reaches one level only.
	e.wantIssued([]string{"multi.ro", "*.multi.ro", "a.b.multi.ro"})

	// Covered from the start: a subdomain, and a site of its own.
	if body := e.sub("blog", "multi.ro"); !strings.Contains(body, "HTTPS e activ, cu certificatul lui multi.ro") {
		t.Fatal("HTTPS not reported")
	}
	e.hosts["www.app.multi.ro"] = ""
	e.post("/sites", url.Values{"domain": {"app.multi.ro"}, "kind": {"static"}})
	m.SetWildcard(ctx, 2, true)
	if e.certOf("site_multi_ro-h2") != "multi.ro" || e.certOf("site_app_multi_ro") != "multi.ro" {
		t.Fatalf("%q %q", e.certOf("site_multi_ro-h2"), e.certOf("site_app_multi_ro"))
	}
	if _, body := e.get("/sites/3"); !strings.Contains(body, "Folosește certificatul lui <strong>multi.ro") || strings.Contains(body, "fără SSL") {
		t.Fatal("shared certificate not shown")
	}
	m.CheckSSL(ctx)
	e.wantIssued([]string{"shop.ro", "www.shop.ro"}) // multi.ro has all it needs

	// Its owner goes: the other site is served without it.
	e.post("/sites/2/delete", url.Values{"confirm": {"multi.ro"}})
	if e.certOf("site_app_multi_ro") != "" {
		t.Fatal("deleted certificate still used")
	}
}

// Certificates from before become wildcard ones by themselves.
func TestUpgradeToWildcard(t *testing.T) {
	e := sslEnv(t)
	m, ctx := e.srv.Sites, t.Context()
	e.post("/sites/1/ssl", url.Values{})
	e.sub("blog", "shop.ro")
	e.ssl.Issue(ctx, []string{"blog.shop.ro"}, filepath.Join(m.OLS.SSLDir, "blog.shop.ro/fullchain.pem"), filepath.Join(m.OLS.SSLDir, "blog.shop.ro/key.pem"), e.ssl.opt)
	e.srv.Store.SetHostSSL(1, true)
	e.cloudflare()
	e.post("/sites/1/dns", url.Values{})
	e.ssl.names, e.ssl.noDNS01 = nil, errors.New("token fără drepturi")
	m.CheckSSL(ctx) // fails: the subdomain joins, by HTTP
	e.wantIssued([]string{"shop.ro", "www.shop.ro", "blog.shop.ro"})
	calls := len(e.ssl.calls)
	m.CheckSSL(ctx)
	if len(e.ssl.calls) != calls {
		t.Fatal("no pause after a failure")
	}
	retry := func() { m.SaveSSLSettings("letsencrypt", "", true); m.CheckSSL(ctx) }
	retry()
	e.wantIssued() // nothing to gain without the wildcard
	if _, body := e.get("/sites/1"); !strings.Contains(body, "token fără drepturi") {
		t.Fatal("the reason isn't shown")
	}
	e.ssl.noDNS01 = nil
	retry()
	retry()
	e.wantIssued([]string{"shop.ro", "*.shop.ro"})
	if h, _ := e.srv.Store.SiteHost(1); h.SSL || e.certOf("site_shop_ro-h1") != "shop.ro" {
		t.Fatal("the subdomain keeps its own certificate")
	}

	// A failed renewal by DNS falls back to HTTP; a good one stays.
	e.ssl.noDNS01 = errors.New("cloudflare picat")
	if _, body := e.post("/sites/1/ssl", url.Values{}); !strings.Contains(body, "cloudflare picat") {
		t.Fatal("failure not reported")
	}
	e.wantIssued()
	cert, _ := m.OLS.CertPaths("shop.ro")
	os.WriteFile(cert, testCert("Let's Encrypt", time.Now().Add(-70*24*time.Hour), 90*24*time.Hour, "shop.ro", "*.shop.ro"), 0o600)
	retry()
	e.wantIssued([]string{"shop.ro", "www.shop.ro", "blog.shop.ro"})
}

// A subdomain that cannot be validated doesn't cost the domain its HTTPS.
func TestBadSubdomain(t *testing.T) {
	e := sslEnv(t)
	m := e.srv.Sites
	m.SaveSSLSettings("letsencrypt", "", true)
	e.sub("bad", "shop.ro")
	e.ssl.badHost = "bad.shop.ro"
	res, err := m.IssueSSL(t.Context(), 1)
	if err != nil || res.Problem == nil {
		t.Fatalf("%+v %v", res, err)
	}
	e.wantIssued([]string{"shop.ro", "www.shop.ro"})
	for range 3 {
		m.SaveSSLSettings("letsencrypt", "", true)
		m.CheckSSL(t.Context())
	}
	e.wantIssued() // the good certificate isn't asked for again
	if _, err := m.IssueHostSSL(t.Context(), 1, 1); err == nil {
		t.Fatal("failure not reported")
	}
	var c sites.Cert
	for _, x := range m.Certs() {
		if x.Name == "bad.shop.ro" {
			c = x
		}
	}
	if c.State.Error == "" {
		t.Fatal("failure not recorded")
	}
}
