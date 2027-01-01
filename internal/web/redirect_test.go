package web

import (
	"net/url"
	"strings"
	"testing"
)

func TestRedirect(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"aalto.md"}, "kind": {"php"}})
	e.post("/sites/subdomain", url.Values{"name": {"blog"}, "parent": {"aalto.md"}})

	// The site's own domain; its PHP no longer runs, the subdomain's does.
	const to = "https://bookzone.md/?utm_source=aalto.md&utm_medium=referral"
	_, body := e.post("/sites/1/hosts/0/redirect", url.Values{"redirect": {to}})
	if !strings.Contains(body, "aalto.md redirecționează spre https://bookzone.md/?utm_source=aalto.md&amp;utm_medium=referral (302)") {
		t.Fatal("not saved")
	}
	c := e.conff("vhosts/site_aalto_md.conf")
	if !strings.Contains(c, "RewriteRule ^ "+to+" [R=302,NE,L]\n") || strings.Contains(c, "lsphp") || !strings.Contains(c, "autoLoadHtaccess        0") {
		t.Fatalf("vhost:\n%s", c)
	}
	if !strings.Contains(e.conff("vhosts/site_aalto_md-h1.conf"), "lsphp") {
		t.Fatal("the subdomain is redirected too")
	}
	for _, p := range []string{"/", "/sites", "/sites/1"} {
		if code, body := e.get(p); code != 200 || !strings.Contains(body, "→ https://bookzone.md/") || !strings.Contains(body, "</html>") {
			t.Fatalf("%s: %d, redirect not shown", p, code)
		}
	}

	// Loops, direct and through another domain, and bad addresses.
	for _, x := range []struct{ host, to, said string }{
		{"0", "https://www.aalto.md/x", "chiar domeniul"},
		{"1", "blog.aalto.md", "chiar domeniul"},
		{"0", "", "scrie adresa"},
		{"0", "javascript://x.md/%0aalert(1)", "nu e validă"},
		{"0", "https://u:p@x.md/", "utilizator"},
		{"0", "https://x.md/%zz", "nu e validă"},
	} {
		if _, body := e.post("/sites/1/hosts/"+x.host+"/redirect", url.Values{"redirect": {x.to}}); !strings.Contains(body, x.said) {
			t.Fatalf("%q accepted", x.to)
		}
	}
	e.post("/sites/1/hosts/1/redirect", url.Values{"redirect": {"aalto.md"}, "redirect_code": {"301"}, "redirect_path": {"1"}})
	if c := e.conff("vhosts/site_aalto_md-h1.conf"); !strings.Contains(c, "RewriteRule ^ https://aalto.md%1 [R=301,NE,QSA,L]\n") {
		t.Fatalf("keep path:\n%s", c)
	}
	if _, body := e.post("/sites/1/hosts/0/redirect", url.Values{"redirect": {"https://blog.aalto.md"}}); !strings.Contains(body, "prin altă redirecționare") {
		t.Fatal("loop accepted")
	}
	if c := e.conff("vhosts/site_aalto_md.conf"); !strings.Contains(c, to) {
		t.Fatal("a refused change was applied")
	}
	if code, _ := e.post("/sites/1/hosts/99/redirect", url.Values{"redirect": {"x.md"}}); code != 404 {
		t.Fatal("unknown host accepted")
	}

	// A stopped domain shows the suspended page, not the redirect.
	e.srv.Sites.OLS.SuspendedDir = t.TempDir()
	e.post("/sites/1/suspend", url.Values{"on": {"1"}, "host": {"0"}})
	if strings.Contains(e.conff("vhosts/site_aalto_md.conf"), to) {
		t.Fatal("redirected while stopped")
	}
	e.post("/sites/1/suspend", url.Values{"on": {"0"}, "host": {"0"}})

	_, body = e.post("/sites/1/hosts/0/redirect", url.Values{"off": {"1"}, "redirect": {to}})
	if c := e.conff("vhosts/site_aalto_md.conf"); !strings.Contains(body, "e oprită") || strings.Contains(c, to) || !strings.Contains(c, "lsphp") {
		t.Fatal("not turned off")
	}

	// Made with the domain; a wrong address makes nothing. A later domain does
	// not inherit the redirect of a deleted one.
	if _, body := e.post("/sites/subdomain", url.Values{"name": {"x"}, "parent": {"aalto.md"}, "redirect": {"ftp://a.md"}}); !strings.Contains(body, "nu a fost creat") {
		t.Fatal("bad address accepted")
	}
	_, body = e.post("/sites/subdomain", url.Values{"name": {"x"}, "parent": {"aalto.md"}, "redirect": {"a.md"}})
	if !strings.Contains(body, "x.aalto.md, redirecționat spre https://a.md/") || !strings.Contains(e.conff("vhosts/site_aalto_md-h2.conf"), "https://a.md/? [R=302") {
		t.Fatal("not created with a redirect")
	}
	e.post("/sites/1/hosts/2/delete", url.Values{})
	e.post("/sites/subdomain", url.Values{"name": {"y"}, "parent": {"aalto.md"}})
	if c := e.conff("vhosts/site_aalto_md-h2.conf"); c == "" || strings.Contains(c, "a.md/?") {
		t.Fatalf("inherited:\n%s", c)
	}
}
