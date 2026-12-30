package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
)

func TestSearchEngineKeys(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.get("/sites")
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"static"}})
	site, _ := e.srv.Store.Site(1)
	dir := filepath.Join(e.root, "shop.ro", site.DocRoot())
	web := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer web.Close()
	e.srv.Sites.WebAddr = strings.TrimPrefix(web.URL, "http://")
	var txt []string
	e.srv.Sites.ResolveTXT = func(context.Context, string) ([]string, error) { return txt, nil }
	index := func() string { b, _ := os.ReadFile(filepath.Join(dir, "index.html")); return string(b) }
	was := index()
	add := func(engine, key string) string {
		_, body := e.post("/sites/1/keys", url.Values{"search": {engine}, "key": {key}})
		return body
	}

	// A tag in the home page: there, found, put back, removed.
	tag := `<meta name="google-site-verification" content="abc_DEF-123">`
	if body := add("google", tag); !strings.Contains(body, "și se vede") || !strings.Contains(index(), tag) {
		t.Fatalf("tag: %s", body)
	}
	if body := add("google", tag); !strings.Contains(body, "deja adăugată") {
		t.Fatal("added twice")
	}
	os.WriteFile(filepath.Join(dir, "index.html"), []byte(was), 0o644)
	if _, body := e.post("/sites/1/keys/1/check", url.Values{}); !strings.Contains(body, "pusă la loc") || !strings.Contains(index(), tag) {
		t.Fatalf("check: %s", body)
	}
	e.post("/sites/1/keys/1/delete", url.Values{})
	if index() != was {
		t.Fatal("index.html is not as it was")
	}

	// A file; one with the same name and other content is not overwritten.
	if body := add("google", "google0123456789abcdef.html"); !strings.Contains(body, "și se vede") {
		t.Fatalf("file: %s", body)
	}
	f := filepath.Join(dir, "BingSiteAuth.xml")
	os.WriteFile(f, []byte("altceva"), 0o644)
	if body := add("bing", "<users><user>0123456789ABCDEF0123456789ABCDEF</user></users>"); !strings.Contains(body, "există deja") {
		t.Fatal("file overwritten")
	}

	// DNS elsewhere: what to add is shown, and it stays after a check.
	add("google", "google-site-verification=tok_TOK-123")
	_, body := e.get("/sites/1")
	if !strings.Contains(body, "De adăugat la furnizorul DNS") || !strings.Contains(body, "google-site-verification=tok_TOK-123") {
		t.Fatal("record not shown")
	}
	keys, _ := e.srv.Store.SiteKeys(1)
	k := keys[len(keys)-1]
	check := func() string {
		_, body := e.post("/sites/1/keys/"+itoa(k.ID)+"/check", url.Values{})
		return body
	}
	if !strings.Contains(check(), "nu a ajuns încă în DNS") {
		t.Fatal("missing record not told")
	}
	txt = []string{"v=spf1 ~all", "google-site-verification=tok_TOK-123"}
	if !strings.Contains(check(), "Cheia se vede") {
		t.Fatal("record not found")
	}

	// WordPress: a must-use plugin, gone with the last tag.
	e.post("/sites", url.Values{"domain": {"blog.ro"}, "kind": {"php"}})
	b, _ := e.srv.Store.Site(2)
	wp := filepath.Join(e.root, "blog.ro", b.DocRoot())
	os.MkdirAll(filepath.Join(wp, "wp-includes"), 0o755)
	os.WriteFile(filepath.Join(wp, "wp-includes", "version.php"), []byte("<?php"), 0o644)
	plugin := func() string {
		b, _ := os.ReadFile(filepath.Join(wp, "wp-content", "mu-plugins", "hpanel-verificare.php"))
		return string(b)
	}
	e.post("/sites/2/keys", url.Values{"search": {"baidu"}, "key": {`<meta name="baidu-site-verification" content="codeva-Ab12Cd34" />`}})
	if !strings.Contains(plugin(), `echo '<meta name="baidu-site-verification" content="codeva-Ab12Cd34">', "\n";`) {
		t.Fatalf("plugin: %s", plugin())
	}
	keys, _ = e.srv.Store.SiteKeys(2)
	// Not through another site.
	e.post("/sites/1/keys/"+itoa(keys[0].ID)+"/delete", url.Values{})
	if plugin() == "" {
		t.Fatal("deleted through another site")
	}
	e.post("/sites/2/keys/"+itoa(keys[0].ID)+"/delete", url.Values{})
	if plugin() != "" {
		t.Fatal("plugin left behind")
	}
}

func TestSearchEngineKeysCloudflare(t *testing.T) {
	e := newCFEnv(t)
	e.srv.Sites.ResolveTXT = func(context.Context, string) ([]string, error) { return nil, nil }
	e.get("/sites")
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"static"}, "cloudflare": {"1"}})
	e.post("/sites/1/keys", url.Values{"search": {"yandex"}, "key": {"0a1b2c3d4e5f6071"}})
	const rec = `"yandex-verification: 0a1b2c3d4e5f6071"`
	e.want("TXT", "ex.ro", rec)
	if id, _ := e.cf.find("TXT", "ex.ro"); e.cf.recs[id]["comment"] != cloudflare.UserMarker {
		t.Fatal("not marked as the panel's")
	}
	e.post("/sites/1/keys/1/delete", url.Values{})
	e.want("TXT", "ex.ro", "")
}

// The panel makes mail.<domain> by itself, also in a zone the site isn't
// linked to, and never replaces what is there.
func TestMailHostUnlinkedZone(t *testing.T) {
	e := newCFEnv(t)
	e.get("/sites")
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"static"}})
	e.post("/sites/1/mail/enable", url.Values{})
	e.want("A", "mail.ex.ro", "203.0.113.7")
	e.want("A", "ex.ro", "")
	e.want("MX", "ex.ro", "")
	e.post("/sites/1/mail/disable", url.Values{})
	e.want("A", "mail.ex.ro", "")

	e.cf.put("", "CNAME", "mail.ex.ro", "ghs.google.com")
	e.post("/sites/1/mail/enable", url.Values{})
	e.srv.Sites.CheckSSL(t.Context())
	e.want("A", "mail.ex.ro", "")
	e.want("CNAME", "mail.ex.ro", "ghs.google.com")

	// Deleted there: made at the next round. Linked later: adopted.
	id, _ := e.cf.find("CNAME", "mail.ex.ro")
	e.cf.del(id)
	e.srv.Sites.CheckSSL(t.Context())
	e.want("A", "mail.ex.ro", "203.0.113.7")
	e.post("/sites/1/dns", url.Values{"cf_proxied": {"1"}})
	e.want("A", "mail.ex.ro", "203.0.113.7")
	if id, _ := e.cf.find("A", "mail.ex.ro"); e.cf.recs[id]["proxied"] == true {
		t.Fatal("behind the proxy")
	}
	e.settled()
}
