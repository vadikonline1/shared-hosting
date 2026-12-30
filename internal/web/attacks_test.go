package web

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/shield"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestAttacks(t *testing.T) {
	e, sh := shieldEnv(t)
	e.login()
	for _, d := range []string{"unu.ro", "doi.ro"} {
		e.post("/sites", url.Values{"domain": {d}, "kind": {"static"}})
	}
	if code, body := e.get("/attacks"); code != 200 || !strings.Contains(body, "Niciun atac acum") {
		t.Fatalf("empty page: %d", code)
	}
	now := time.Now()
	add := func(a store.SiteAttack) {
		t.Helper()
		a.Started, a.Last = now.Add(-20*time.Minute), now
		if err := e.srv.Store.SaveAttack(&a); err != nil {
			t.Fatal(err)
		}
	}
	add(store.SiteAttack{SiteID: 1, Big: true, Hits: 40, IPs: 6, Blocked: 5, Kinds: map[string]int{"web_attack": 40, shield.FloodKind: 1}, Peak: 9000, PeakIPs: 800,
		Top: []store.AttackIP{{IP: "203.0.113.5", Hits: 30, Blocked: true}}, Samples: []string{"GET /<script>alert(1)</script> → 404"}})
	add(store.SiteAttack{SiteID: 2, Hits: 3, IPs: 1, Kinds: map[string]int{"web_probe": 3}})
	add(store.SiteAttack{SiteID: 2, Ended: now, Hits: 7, IPs: 1, Kinds: map[string]int{"web_login": 7}})

	_, body := e.get("/attacks")
	for _, s := range []string{"unu.ro", "doi.ro", "atac mare", "atac mic", "Atacuri web", "9000 cereri pe minut", "203.0.113.5", "Login pe site-uri", "&lt;script&gt;", "Under Attack", "20 min", `action="/attacks/settings"`} {
		if s == "Under Attack" {
			s = "proxy-ul Cloudflare" // not proxied yet
		}
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
	// The banner is on every other page, for the big one only.
	if _, b := e.get("/sites"); !strings.Contains(b, "Atac în desfășurare</b> asupra unu.ro.") {
		t.Error("no banner")
	}
	if _, b := e.get("/attacks?site=2"); strings.Contains(b, "unu.ro</a>") || !strings.Contains(b, "asupra doi.ro") {
		t.Error("filter by site")
	}
	if code, _ := e.get("/attacks?site=99"); code != 404 {
		t.Error("unknown site", code)
	}

	// Settings.
	e.post("/attacks/settings", url.Values{"alert": {"all"}, "flood": {"5000"}})
	if s := sh.Settings(); s.SiteAlert != shield.AlertAll || s.SiteFlood != 5000 {
		t.Fatalf("%+v", s)
	}
	for _, v := range []url.Values{{"alert": {"x"}, "flood": {"5000"}}, {"alert": {"off"}, "flood": {"1"}}, {"alert": {"off"}}} {
		e.post("/attacks/settings", v)
	}
	if s := sh.Settings(); s.SiteAlert != shield.AlertAll || s.SiteFlood != 5000 {
		t.Fatalf("invalid values saved: %+v", s)
	}

	// A client sees only their own sites and cannot change anything.
	e.post("/users", url.Values{"username": {"client"}, "password": {"parola-client-1"}, "role": {"client"}, "sites": {"2"}})
	c := e.as()
	c.get("/login")
	if _, b := c.post("/login", url.Values{"username": {"client"}, "password": {"parola-client-1"}}); !strings.Contains(b, "client") {
		t.Fatal("client login")
	}
	code, b := c.get("/attacks")
	if code != 200 || !strings.Contains(b, "doi.ro") || strings.Contains(b, "unu.ro") || strings.Contains(b, "/attacks/settings") || strings.Contains(b, "/shield") {
		t.Fatalf("client page %d", code)
	}
	if _, b := c.get("/sites"); strings.Contains(b, "Atac în desfășurare") {
		t.Error("the client learns about another's site")
	}
	if code, _ := c.get("/attacks?site=1"); code != 404 {
		t.Error("another's site", code)
	}
	if code, _ := c.post("/attacks/settings", url.Values{"alert": {"off"}, "flood": {"5000"}}); code != 403 {
		t.Error("client settings", code)
	}
}
