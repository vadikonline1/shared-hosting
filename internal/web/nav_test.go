package web

import (
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// The grouped menu of a site must still lead to every section, and each link
// to a tab must have its panel on the page.
func TestSiteMenu(t *testing.T) {
	e, _ := shieldEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"unu.ro"}, "kind": {"php"}})
	menu := func(path string) (string, string) {
		t.Helper()
		code, body := e.get(path)
		_, m, ok := strings.Cut(body, `<nav class="sitenav"`)
		m, _, end := strings.Cut(m, "</nav>")
		if code != 200 || !ok || !end {
			t.Fatalf("%s: %d, no site menu", path, code)
		}
		return m, body
	}
	m, body := menu("/sites/1")
	for _, h := range []string{"#overview", "#domains", "#dns", "#mail", "#php", "#speed", "#cron", "/install", "/files", "#db", "/backups", "#sftp", "#secrets", "#bots", "/logs", "#danger"} {
		if strings.Count(m, `href="/sites/1`+h+`"`) != 1 {
			t.Errorf("menu lacks %s", h)
		}
	}
	for _, id := range regexp.MustCompile(`href="/sites/1#(\w+)"`).FindAllStringSubmatch(m, -1) {
		if !strings.Contains(body, `id="`+id[1]+`" data-tab`) {
			t.Errorf("no panel for #%s", id[1])
		}
	}
	// The site's attacks and logs keep the menu, with their own link marked.
	for path, link := range map[string]string{"/attacks?site=1": "/attacks?site=1", "/sites/1/logs": "/sites/1/logs"} {
		if m, _ := menu(path); !strings.Contains(m, `href="`+link+`" aria-current="page"`) {
			t.Errorf("%s not marked", path)
		}
	}
}

// Each domain has its own page: the header acts on it alone and the menu has
// only what is installed there.
func TestHostPages(t *testing.T) {
	e, _ := shieldEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"unu.ro"}, "kind": {"php"}})
	e.post("/sites/1/hosts", url.Values{"host": {"blog.unu.ro"}})
	e.post("/sites/1/hosts", url.Values{"host": {"gol.unu.ro"}})
	e.post("/sites", url.Values{"domain": {"app.unu.ro"}, "kind": {"static"}})
	root := e.srv.Sites.OLS.SiteRoot("unu.ro") + "/public_html/"
	write := func(p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(root+p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+p, []byte("<?php"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("blog.unu.ro/wp-includes/version.php")
	if err := e.srv.Store.SaveSiteGit(&store.SiteGit{SiteID: 1, URL: "https://github.com/a/b", Mode: "branch", Branch: "main", Target: "public_html/unu.ro", HookSecret: "x"}); err != nil {
		t.Fatal(err)
	}
	page := func(path string) (head, dev, menu, body string) {
		t.Helper()
		code, body := e.get(path)
		if code != 200 {
			t.Fatalf("%s: %d", path, code)
		}
		_, head, _ = strings.Cut(body, `<div class="page-head">`)
		head, _, _ = strings.Cut(head, "<nav")
		_, menu, _ = strings.Cut(body, `<nav class="sitenav"`)
		menu, _, _ = strings.Cut(menu, "</nav>")
		_, dev, _ = strings.Cut(menu, `id="site-dev"`)
		dev, _, _ = strings.Cut(dev, "</div>")
		return
	}
	const q = "?host=blog.unu.ro"
	for path, want := range map[string]map[string]bool{
		"/sites/1":                 {"#git": true, "/wordpress": false, "/laravel": false, "#docker": false, "app.unu.ro": false},
		"/sites/1" + q:             {"#git": false, "/wordpress" + q: true, "/laravel": false, "#docker": false},
		"/sites/1?host=gol.unu.ro": {"#git": false, "/wordpress": false, "/laravel": false, "/install?host=gol.unu.ro": true},
		"/sites/1/logs" + q:        {"/wordpress" + q: true, "#git": false},
		"/sites/1/files?p=" + "public_html%2Fblog.unu.ro": {"/wordpress" + q: true, "#git": false},
		"/sites/1?host=altul.ro":                          {"#git": true},
	} {
		_, dev, _, _ := page(path)
		for link, on := range want {
			if strings.Contains(dev, link) != on {
				t.Errorf("%s: %s in Dezvoltare: %v", path, link, !on)
			}
		}
	}
	for _, p := range []string{"/sites/1" + q, "/sites/1/install" + q, "/sites/1/wordpress" + q, "/sites/1/backups" + q, "/sites/1/terminal" + q, "/sites/1/laravel" + q} {
		head, _, menu, _ := page(p)
		if !strings.Contains(head, "<h1>blog.unu.ro</h1>") || strings.Contains(head, "Toate domeniile") || !strings.Contains(head, `name="host" value="1"`) {
			t.Errorf("%s: header is not the subdomain's: %s", p, head)
		}
		if strings.Contains(menu, "#danger") || !strings.Contains(menu, "Comune cu unu.ro") {
			t.Errorf("%s: menu of the whole site", p)
		}
	}
	// Every link of the menus leads to a page that has the section.
	for _, p := range []string{"/sites/1", "/sites/1" + q} {
		_, _, menu, _ := page(p)
		for _, l := range regexp.MustCompile(`href="(/sites/1[^"#]*)(?:#(\w+))?"`).FindAllStringSubmatch(menu, -1) {
			_, _, _, body := page(strings.ReplaceAll(l[1], "&amp;", "&"))
			if l[2] != "" && !strings.Contains(body, `id="`+l[2]+`" data-tab`) {
				t.Errorf("%s: nothing at %s", p, l[0])
			}
		}
	}
	// The switch lists the whole family, from any member.
	for _, p := range []string{"/sites/1", "/sites/1" + q, "/sites/2"} {
		head, _, _, _ := page(p)
		for _, l := range []string{`href="/sites/1"`, `href="/sites/1?host=gol.unu.ro"`, `href="/sites/2"`} {
			if !strings.Contains(head, l) {
				t.Errorf("%s: no way to %s", p, l)
			}
		}
	}
	// A form returns to the domain whose page sent it.
	r := httptest.NewRequest("POST", "/sites/1/restart", nil)
	for _, c := range [][3]string{
		{"/sites/1" + q, "/sites/1#db", "/sites/1" + q + "#db"}, {"/sites/1" + q, "/sites/2", "/sites/2"}, {"/sites/1", "/sites/1#db", "/sites/1#db"},
		{"/sites/1" + q, "/sites/1?host=unu.ro#git", "/sites/1?host=unu.ro#git"}, {"/sites/2" + q, "/sites/1", "/sites/1"},
	} {
		r.Header.Set("Referer", "https://panel.ro"+c[0])
		if got := keepHost(r, c[1]); got != c[2] {
			t.Errorf("from %s to %s: %s", c[0], c[1], got)
		}
	}
	// The list of sites opens the subdomain's own page.
	if _, body := e.get("/sites"); strings.Count(body, `href="/sites/1`+q+`"`) != 2 {
		t.Error("the list does not lead to the subdomain")
	}
}
