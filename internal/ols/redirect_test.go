package ols

import (
	"strings"
	"testing"
)

func TestCheckRedirect(t *testing.T) {
	for in, want := range map[string]string{
		" bookzone.md ":                   "https://bookzone.md/",
		"HTTP://Bookzone.MD?utm=1":        "http://bookzone.md/?utm=1",
		"https://a.md:8443/x y/ă?q={1}":   "https://a.md:8443/x%20y/%C4%83?q=%7B1%7D",
		"https://a.md/%C4%83?a=b%26c#sus": "https://a.md/%C4%83?a=b%26c#sus",
	} {
		if got, err := CheckRedirect(in, false); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "/contact", "ftp://a.md", "javascript:alert(1)", "https://", "https://a", "https://1.2.3.4/",
		"https://u@a.md/", "https://a.md:99999999/", "https://a.md/%", "https://a.md/?q=%2", "https://a.md/?q=%g1",
		"https://a.md/\n  END_rules\n}", "https://a.md/" + strings.Repeat("a", 2000)} {
		if got, err := CheckRedirect(in, false); err == nil {
			t.Errorf("%q accepted: %q", in, got)
		}
	}
	if _, err := CheckRedirect("https://a.md/#sus", true); err == nil {
		t.Error("fragment accepted with the visitor's path")
	}
}

func TestRedirectRules(t *testing.T) {
	r := Redirect{To: "https://a.md/x%20$1?q=%C4$2", Code: 302}
	if got := r.Rules(); !strings.HasSuffix(got, "\n"+`RewriteRule ^ https://a.md/x\%2520\$1?q=\%C4\$2 [R=302,NE,L]`) {
		t.Errorf("references:\n%s", got)
	}
	s := Site{Domain: "b.md", Wildcard: true, Redirect: Redirect{To: "https://app.b.md/", Code: 302}}
	if got := s.RedirectRules(); !strings.HasPrefix(got, `RewriteCond %{HTTP_HOST} ^app\.b\.md(:[0-9]+)?$ [NC]`) {
		t.Errorf("wildcard loop:\n%s", got)
	}
}
