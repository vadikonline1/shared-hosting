package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestSiteBots(t *testing.T) {
	e, _ := shieldEnv(t)
	e.login()
	for _, d := range []string{"a.ro", "b.ro"} {
		e.post("/sites", url.Values{"domain": {d}, "kind": {"static"}})
	}
	e.post("/sites", url.Values{"domain": {"c.ro"}, "kind": {"proxy"}, "upstream": {"127.0.0.1:3000"}})
	conf := func(slug string) string {
		b, err := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_"+slug+".conf"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	check := func(slug string, want map[string]bool) {
		t.Helper()
		c := conf(slug)
		for bot, on := range want {
			if strings.Contains(c, bot) != on {
				t.Errorf("%s: %s, want refused=%v", slug, bot, on)
			}
		}
	}
	for _, s := range []string{"a_ro", "b_ro", "c_ro"} {
		check(s, map[string]bool{"sqlmap": true, "GPTBot": true, "PerplexityBot": false, "AhrefsBot": false})
	}
	if c := conf("a_ro"); strings.Index(c, "GPTBot") > strings.Index(c, "https://%{HTTP_HOST}") && strings.Contains(c, "https://%{HTTP_HOST}") {
		t.Error("the redirect comes first")
	}

	// A site's own choice, also of nobody.
	if _, body := e.post("/sites/1/bots", url.Values{"mode": {"own"}, "kind": {"seo", "x"}}); !strings.Contains(body, "Pe acest site: blochează Boți SEO") {
		t.Fatal(body)
	}
	e.post("/sites/2/bots", url.Values{"mode": {"own"}})
	check("a_ro", map[string]bool{"AhrefsBot": true, "GPTBot": false})
	check("b_ro", map[string]bool{"sqlmap": false, "GPTBot": false})

	// The server's choice changes only the sites that follow it.
	e.post("/shield/bots", url.Values{"kind": {"aisearch"}})
	check("a_ro", map[string]bool{"AhrefsBot": true, "PerplexityBot": false})
	check("b_ro", map[string]bool{"PerplexityBot": false})
	check("c_ro", map[string]bool{"PerplexityBot": true, "GPTBot": false})
	if _, body := e.get("/sites/2"); !strings.Contains(body, "Ca pe server: blochează Căutare și asistenți AI") || !strings.Contains(body, `value="own" checked`) {
		t.Error("the choices are not shown")
	}
	e.post("/sites/2/bots", url.Values{"mode": {"server"}, "kind": {"seo"}})
	check("b_ro", map[string]bool{"PerplexityBot": true, "AhrefsBot": false})

	// What was seen, per site and on the whole server.
	day := time.Now().UTC().Truncate(24 * time.Hour)
	for range 2 {
		if err := e.srv.Store.AddBotHits(map[store.BotHit]store.BotCount{
			{Day: day.Unix(), Site: "a_ro", Kind: "ai", Bot: "GPTBot"}:                        {Hits: 21, Refused: 20},
			{Day: day.AddDate(0, 0, -20).Unix(), Site: "a_ro", Kind: "ai", Bot: "Bytespider"}: {Hits: 5},
		}, day.AddDate(0, 0, -30)); err != nil {
			t.Fatal(err)
		}
	}
	_, all := e.get("/shield")
	_, a := e.get("/sites/1")
	_, b := e.get("/sites/2")
	if row := "<td>42</td><td><span class=\"badge on\">40</span>"; !strings.Contains(all, row) || !strings.Contains(a, row) || strings.Contains(b, row) {
		t.Error("counts")
	}
	if strings.Contains(a, "<b>Bytespider</b>") {
		t.Error("older than 7 days")
	}
}

func TestSiteBotsOwner(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"a.ro"}, "kind": {"static"}})
	e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}, "role": {"client"}})
	ion := e.as()
	ion.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	if code, _ := ion.post("/sites/1/bots", url.Values{"mode": {"own"}}); code != 404 && code != 403 {
		t.Fatalf("someone else's site: %d", code)
	}
	if s, _ := e.srv.Store.Site(1); s.Bots != "" {
		t.Fatal("changed")
	}
}
