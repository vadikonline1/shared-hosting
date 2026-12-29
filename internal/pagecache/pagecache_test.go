package pagecache

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	ok := []Config{
		{}, {On: true, TTL: 300}, {On: true, TTL: 3600, Exclude: []string{"/", "/cos", "/contul meu"[:7], "/știri"}, Cookies: []string{"popup_seen", "banner_*"}},
	}
	for _, c := range ok {
		if err := c.Check(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
		if got := Parse(c.String()); got.String() != c.String() {
			t.Errorf("round trip: %s != %s", got, c)
		}
	}
	for _, c := range []Config{
		{On: true}, {On: true, TTL: 7},
		{Exclude: []string{"cos"}}, {Exclude: []string{"/a b"}}, {Exclude: []string{"/a\nRewriteRule"}}, {Exclude: []string{"/a{b}"}}, {Exclude: make([]string, 51)},
		{Cookies: []string{"a b"}}, {Cookies: []string{"*"}}, {Cookies: []string{"a*"}}, {Cookies: []string{"a|b"}}, {Cookies: []string{"x\ny"}},
		{Cookies: []string{"PHPSESSID"}}, {Cookies: []string{"wordpress_logged_in_x"}}, {Cookies: []string{"wp_*"}}, {Cookies: []string{"woocommerce_cart_hash"}}, {Cookies: []string{"auth_token"}},
	} {
		if c.Check() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if Parse(`{"on":true,"ttl":5}`).On || Parse("x").On || Parse("").On {
		t.Error("bad saved value is on")
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{
		"/cos": "/cos", " cos ": "/cos", "https://a.ro/contul%20meu/?x=1": "/contul meu/", "https://a.ro": "/", "/blog/*": "/blog/", "": "",
	} {
		if got := CleanPath(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestRules(t *testing.T) {
	if (Config{}).Rules() != "" {
		t.Fatal("rules without cache")
	}
	r := Config{On: true, TTL: 300, Exclude: []string{"/", "/coș.php/"}, Cookies: []string{"a.b", "x_*"}}.Rules()
	for _, want := range []string{
		"RewriteRule ^/\\.well-known/hpanel-cache/ - [L]\nRewriteRule ^ - [E=HP_CACHE:1]\n",
		"RewriteCond %{REQUEST_URI} ^/+(index\\.php)?$ [OR]\n",
		"RewriteCond %{REQUEST_URI} ^/+co...php(/|$) [OR]\n",
		"|a\\.b=|x_))",
		"%{HTTP:Authorization} . [OR]",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	// The last word belongs to the rule that turns requests away.
	if !strings.HasSuffix(r, "RewriteCond %{REQUEST_METHOD} !^(GET|HEAD)$\nRewriteRule ^ - [E=HP_CACHE:0,E=Cache-Control:no-cache,E=Cache-Control:vary=bypass]\n") {
		t.Errorf("order:\n%s", r)
	}
}

// The web server uses PCRE; so does Perl's syntax.
func TestUnknownCookie(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("perl lipsește")
	}
	re := Config{On: true, TTL: 300, Cookies: []string{"popup", "seen_*"}}.UnknownCookie()
	for cookie, unknown := range map[string]bool{
		"": false, "_ga=GA1.2.3; _gid=x": false, "_ga_ABC=1;_fbp=2 ": false, "CookieConsent=yes; _ga=1": false, "wordpress_test_cookie=WP%20Cookie": false,
		"popup=1": false, "seen_a=1; popup=": false, "sbjs_first=typ%3Dtypein": false,
		"PHPSESSID=abc": true, "_ga=1; PHPSESSID=abc": true, "PHPSESSID=abc; _ga=1": true, "wordpress_logged_in_x=1": true, "popup2=1": true, " lang=ro": true,
		"_ga=1;;  sid=2": true, "x_ga=1": true, "_ga=1; a": true, "wp-postpass_x=1": true, "comment_author_x=Ion": true, "_ga=1;\tsid=2": true,
	} {
		out, err := exec.Command(perl, "-e", `print $ARGV[1] =~ /$ARGV[0]/ ? "1" : "0"`, re, cookie).Output()
		if err != nil {
			t.Fatal(err)
		}
		if (string(out) == "1") != unknown {
			t.Errorf("%q: unknown=%s", cookie, out)
		}
	}
}

func TestPrepend(t *testing.T) {
	c := Config{On: true, TTL: 600}
	s, err := c.Prepend("")
	if err != nil || !strings.Contains(s, "const TTL = 600;") || strings.Contains(s, "include") {
		t.Fatalf("%v\n%s", err, s)
	}
	if s, _ = c.Prepend("/home/a.ro/waf.php"); !strings.HasSuffix(s, "include '/home/a.ro/waf.php';\n") {
		t.Fatal("chain missing")
	}
	if s, _ = c.Prepend("none"); strings.Contains(s, "include") {
		t.Fatal("none included")
	}
	if _, err = c.Prepend("a'.system(1).'"); err == nil {
		t.Fatal("quote accepted")
	}
	for _, code := range []string{"rule", "stream", "empty", "status", "error", "app", "session", "cookie", "header", "vary", "type", "nonce", "encoding"} {
		if Why(code) == "" || !strings.Contains(prepend, "'"+code) && !strings.Contains(prepend, ": "+code) {
			t.Errorf("reason %q", code)
		}
	}
	if php, err := exec.LookPath("php"); err == nil {
		f := filepath.Join(t.TempDir(), "p.php")
		os.WriteFile(f, []byte(s), 0o600)
		if out, err := exec.Command(php, "-l", f).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
}

func TestSizeAndClean(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "w1", "a", "b"), 0o755)
	old, fresh, own := filepath.Join(d, "w1", "a", "b", "1"), filepath.Join(d, "w1", "a", "2"), filepath.Join(d, "w1", ".cacheman.shm")
	for _, f := range []string{old, fresh, own} {
		os.WriteFile(f, []byte("page"), 0o600)
	}
	os.Chtimes(old, time.Now(), time.Now().Add(-time.Hour))
	if u, err := Size(d); err != nil || u.Pages != 2 || u.Bytes != 8 {
		t.Fatal(u, err)
	}
	if n, err := Clean(d, time.Now().Add(-time.Minute)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := Clean(d, time.Time{}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := os.Stat(own); err != nil {
		t.Fatal("removed the web server's index")
	}
	if u, err := Size(filepath.Join(d, "none")); u.Pages != 0 || err != nil {
		t.Fatal(u, err)
	}
}
