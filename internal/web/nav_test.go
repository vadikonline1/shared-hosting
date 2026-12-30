package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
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
	for _, h := range []string{"#overview", "#domains", "#dns", "#mail", "#php", "#speed", "#git", "#cron", "/terminal", "/files", "#db", "/backups", "#sftp", "#secrets", "#bots", "/logs", "#danger"} {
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
