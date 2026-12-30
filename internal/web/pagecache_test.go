package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/pagecache"
	"github.com/vadikonline1/shared-hosting/internal/sites"
)

func TestPageCachePerSite(t *testing.T) {
	e := newEnv(t)
	lsws := fakeLSWS(t)
	m := e.srv.Sites
	m.LSWSDir, m.OLS.PHPBinary, m.PHPIniDir = lsws, filepath.Join(lsws, "lsphp85", "bin", "lsphp"), t.TempDir()
	m.PageCacheDir = "/var/cache/hpanel-test-none"
	e.login()
	for _, d := range []string{"a.ro", "b.ro"} {
		e.post("/sites", url.Values{"domain": {d}, "kind": {"php"}})
	}
	e.post("/sites", url.Values{"domain": {"c.ro"}, "kind": {"static"}})
	conf := func(slug string) string {
		b, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_"+slug+".conf"))
		return string(b)
	}
	php := filepath.Join(m.PHPIniDir, "site_a_ro", "web", "cache.php")
	if c := conf("a_ro"); !strings.Contains(c, "/hpanel-test-none/a_ro-app") || strings.Contains(c, "HP_CACHE") || strings.Contains(c, "auto_prepend_file") {
		t.Fatalf("cache is not off by default:\n%s", c)
	}
	if strings.Contains(conf("c_ro"), "module cache") {
		t.Fatal("static site has a page cache")
	}

	other := conf("b_ro")
	_, body := e.post("/sites/1/cache", url.Values{"on": {"1"}, "ttl": {"600"}, "exclude": {"https://a.ro/cos/\n/contul-meu"}, "cookies": {"popup_seen"}})
	if !strings.Contains(body, "Cache-ul de pagini e pornit") {
		t.Fatalf("save: %s", body)
	}
	c := conf("a_ro")
	for _, want := range []string{
		"storagePath             /var/cache/hpanel-test-none/a_ro\n", "E=HP_CACHE:1", "^/+cos(/|$)", "^/+contul-meu(/|$)", "popup_seen=",
		`auto_prepend_file "` + php + `"`, `:/tmp/:` + filepath.Dir(php) + `/"`, "context /.well-known/hpanel-cache/", "address                 127.0.0.1:8090",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in\n%s", want, c)
		}
	}
	// The site's own rules and redirects come after the cache's.
	// Refused robots come before both, or they would be served from the cache.
	if i := strings.Index(c, "E=HP_CACHE:1"); i > strings.Index(c, `(\.env(`) || i < strings.Index(c, "GPTBot") {
		t.Error("cache rules are not in their place")
	}
	if b, _ := os.ReadFile(php); !strings.Contains(string(b), "const TTL = 600;") {
		t.Fatal("PHP part missing")
	}
	if conf("b_ro") != other {
		t.Fatal("another site changed")
	}
	if _, body = e.get("/sites/1"); !strings.Contains(body, ">/cos/\n/contul-meu</textarea>") || !strings.Contains(body, `value="600" selected`) {
		t.Fatal("saved values not shown")
	}
	// The site's own auto_prepend_file still runs.
	if err := m.Store.SetSitePHPIni(1, "auto_prepend_file = \"/home/a.ro/waf.php\"\n"); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(php); !strings.HasSuffix(string(b), "include '/home/a.ro/waf.php';\n") {
		t.Fatal("own auto_prepend_file lost")
	}

	for _, bad := range []url.Values{{"cookies": {"PHPSESSID"}}, {"exclude": {"/a{b}"}}, {"ttl": {"5"}}} {
		v := url.Values{"on": {"1"}, "ttl": {"600"}}
		for k := range bad {
			v[k] = bad[k]
		}
		if _, body := e.post("/sites/1/cache", v); strings.Contains(body, "e pornit. Paginile") {
			t.Errorf("accepted %v", bad)
		}
	}
	if err := m.SetPageCache(3, pagecache.Config{On: true, TTL: 300}); err == nil {
		t.Fatal("static site accepted")
	}

	// A subdomain shares the site's cache, so one purge empties both.
	e.post("/sites/1/hosts", url.Values{"host": {"x.ro"}})
	files, _ := filepath.Glob(filepath.Join(e.conf, "vhosts", "site_a_ro-h*.conf"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	if b, _ := os.ReadFile(files[0]); !strings.Contains(string(b), "/hpanel-test-none/a_ro\n") || !strings.Contains(string(b), "E=HP_CACHE:1") {
		t.Fatal("extra domain without the cache")
	}

	// Off: another store, so pages kept before cannot come back. The PHP
	// file stays until the web server has reloaded.
	e.post("/sites/1/cache", url.Values{"ttl": {"600"}})
	if c := conf("a_ro"); !strings.Contains(c, "/a_ro-app") || strings.Contains(c, "HP_CACHE") || strings.Contains(c, "auto_prepend_file") {
		t.Fatal("not turned off")
	}
	if _, err := os.Stat(php); err != nil {
		t.Fatal("PHP file removed too early")
	}
}

func TestPageCachePurge(t *testing.T) {
	e := newEnv(t)
	lsws := fakeLSWS(t)
	m := e.srv.Sites
	m.LSWSDir, m.OLS.PHPBinary, m.PHPIniDir = lsws, filepath.Join(lsws, "lsphp85", "bin", "lsphp"), t.TempDir()
	m.PageCacheDir = "/var/cache/hpanel-test-none"
	// Stands for OLS: passes the purge address on to the panel and keeps
	// one page.
	var purged []string
	kept := false
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, pagecache.PurgePath) {
			resp, err := http.Get(e.url + r.URL.Path)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			if resp.Header.Get("X-LiteSpeed-Purge") == "*" {
				purged, kept = append(purged, r.Host), false
			}
			w.WriteHeader(resp.StatusCode)
			return
		}
		switch {
		case r.URL.Path == "/fisier.html":
		case r.Header.Get("X-HPanel-Nocache") != "":
			time.Sleep(20 * time.Millisecond)
			w.Header().Set("X-HPanel-Cache", "rule")
		case r.URL.Path == "/sesiune":
			w.Header().Set("X-HPanel-Cache", "session")
		case r.URL.Path == "/muta":
			http.Redirect(w, r, "https://alt.ro/", http.StatusFound)
		case kept:
			w.Header().Set("X-LiteSpeed-Cache", "hit")
		default:
			kept = true
			w.Header().Set("X-LiteSpeed-Cache", "miss")
		}
	}))
	defer web.Close()
	m.WebAddr = strings.TrimPrefix(web.URL, "http://")
	e.login()
	e.post("/sites", url.Values{"domain": {"a.ro"}, "kind": {"php"}})
	if _, body := e.post("/sites/1/cache/purge", url.Values{}); len(purged) != 0 || strings.Contains(body, "nu a putut") {
		t.Fatal("purge with the cache off")
	}
	e.post("/sites/1/cache", url.Values{"on": {"1"}, "ttl": {"300"}})
	if _, body := e.post("/sites/1/cache/purge", url.Values{}); len(purged) != 1 || purged[0] != "a.ro" || !strings.Contains(body, "a fost golit") {
		t.Fatalf("purge: %v", purged)
	}
	if code, _ := e.get(pagecache.PurgePath + "abc"); code != http.StatusNotFound {
		t.Fatalf("made-up token: %d", code)
	}

	for path, want := range map[string]string{"/": "din cache pleacă în", "/sesiune": "pornește o sesiune PHP", "/fisier.html": "E un fișier"} {
		if _, body := e.post("/sites/1/cache/measure", url.Values{"path": {path}}); !strings.Contains(body, want) {
			t.Errorf("%s: no %q", path, want)
		}
	}
}

func TestSpeedText(t *testing.T) {
	ms := time.Millisecond
	for want, sp := range map[string]sites.Speed{
		"Pagina e făcută de PHP în 180 ms; din cache pleacă în 1,5 ms, de 120 de ori mai repede.": {Made: 180 * ms, Kept: 1500 * time.Microsecond, Hit: true},
		"Pagina e făcută de PHP în 10 ms; din cache pleacă în 2,0 ms, de 5 ori mai repede.":       {Made: 10 * ms, Kept: 2 * ms, Hit: true},
		"Pagina e făcută de PHP în 10 ms. Nu se păstrează în cache: x.":                           {Made: 10 * ms, Why: "x"},
	} {
		if got := speedText(sp, true); got != want {
			t.Errorf("%q", got)
		}
	}
}
