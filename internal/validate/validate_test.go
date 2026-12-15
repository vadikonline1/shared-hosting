package validate

import "testing"

func TestDomain(t *testing.T) {
	good := map[string]string{"Example.COM": "example.com", " a-b.co.uk ": "a-b.co.uk", "x1.ro": "x1.ro"}
	for in, want := range good {
		got, err := Domain(in)
		if err != nil || got != want {
			t.Errorf("Domain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "localhost", "1.2.3.4", "*.example.com", "-a.com", "a-.com", "ex ample.com",
		"example.com.", "../etc.com", "a/b.com", "a\nb.com", "exa{mple}.com", "a..com", "ex_ample.com"}
	for _, in := range bad {
		if _, err := Domain(in); err == nil {
			t.Errorf("Domain(%q) accepted", in)
		}
	}
}

func TestIdent(t *testing.T) {
	for _, ok := range []string{"wp", "shop_1", "a"} {
		if _, err := Ident(ok); err != nil {
			t.Errorf("Ident(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1db", "Wp", "a-b", "a`b", "toolongidentifier_x", "a b"} {
		if _, err := Ident(bad); err == nil {
			t.Errorf("Ident(%q) accepted", bad)
		}
	}
}

func TestSiteSlug(t *testing.T) {
	cases := map[string]string{"example.com": "example_com", "1site.ro": "s1site_ro", "a-very-long-domain.com": "a_very_long"}
	for in, want := range cases {
		if got := SiteSlug(in); got != want {
			t.Errorf("SiteSlug(%q) = %q; want %q", in, got, want)
		}
	}
}
