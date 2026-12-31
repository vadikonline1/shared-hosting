package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/waf"
)

func wafEnv(t *testing.T) *env {
	e, _ := shieldEnv(t)
	d := t.TempDir()
	for _, n := range []string{"mod_security.so", waf.BodyModule} {
		if err := os.WriteFile(filepath.Join(d, n), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.Sites.OLS.WAFModule, e.srv.Sites.OLS.WAFLog = filepath.Join(d, "mod_security.so"), filepath.Join(d, "waf.log")
	return e
}

func TestSiteWAF(t *testing.T) {
	e := wafEnv(t)
	e.login()
	for _, d := range []string{"a.ro", "b.ro"} {
		e.post("/sites", url.Values{"domain": {d}, "kind": {"php"}})
	}
	rules := func(slug string) string {
		b, _ := os.ReadFile(filepath.Join(e.conf, "waf", "site_"+slug+".conf"))
		return string(b)
	}
	mode := func(a, b string) {
		t.Helper()
		for slug, want := range map[string]string{"a_ro": a, "b_ro": b} {
			if got := rules(slug); want == "" && got != "" || want != "" && !strings.Contains(got, "'"+slug+" "+want+" ") {
				t.Errorf("%s: want %q in %s", slug, want, got)
			}
		}
	}
	mode("block", "block") // on by itself
	if _, body := e.post("/sites/1/waf", url.Values{"mode": {"monitor"}}); !strings.Contains(body, "doar înregistrează atacurile") {
		t.Error("message")
	}
	mode("monitor", "block")
	e.post("/shield/waf", url.Values{"mode": {"off"}})
	mode("monitor", "")
	e.post("/sites/1/waf", url.Values{"mode": {"x"}})
	mode("monitor", "")
	e.post("/sites/1/waf", url.Values{"mode": {""}})
	mode("", "")
	e.post("/shield/waf", url.Values{"mode": {"block"}})
	mode("block", "block")

	// A request stopped by mistake is let through on that page, on that site.
	now := time.Now()
	day := now.UTC().Truncate(24 * time.Hour).Unix()
	if err := e.srv.Store.AddWAF(map[store.WAFDay]store.WAFCount{{Day: day, Site: "a_ro", Kind: "sqli"}: {Hits: 31, Blocked: 30}},
		[]store.WAFEvent{{At: now, Site: "a_ro", IP: "203.0.113.9", Method: "POST", Path: "/contact-<b>", Kind: "sqli", Rules: `[{"ID":942350,"Where":"ARGS:msg"}]`, Blocked: true},
			{At: now, Site: "a_ro", IP: "203.0.113.9", Method: "POST", Path: "/contact", Kind: "sqli", Rules: `[{"ID":942350,"Where":"ARGS:msg"}]`, Blocked: true}},
		now.AddDate(0, 0, -30), 500); err != nil {
		t.Fatal(err)
	}
	_, a := e.get("/sites/1")
	_, b := e.get("/sites/2")
	_, all := e.get("/shield")
	for n, p := range map[string]string{"site": a, "server": all} {
		if !strings.Contains(p, "/contact") || !strings.Contains(p, "203.0.113.9") || !strings.Contains(p, "SQL injection") || strings.Contains(p, "contact-<b>") {
			t.Error(n + ": what was stopped")
		}
	}
	if strings.Contains(b, "203.0.113.9") {
		t.Error("shown on another site")
	}
	if e.post("/sites/2/waf/allow", url.Values{"event": {"2"}}); strings.Contains(rules("b_ro"), "942350") {
		t.Error("another site's request")
	}
	if e.post("/sites/1/waf/allow", url.Values{"event": {"1"}}); strings.Contains(rules("a_ro"), "942350") {
		t.Error("an address that is not safe in the rules")
	}
	e.post("/sites/1/waf/allow", url.Values{"event": {"2"}})
	if !strings.Contains(rules("a_ro"), `@streq /contact" "id:9901000,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942350"`) {
		t.Error(rules("a_ro"))
	}
	e.post("/sites/1/waf/forget", url.Values{"skip": {"942350 /contact"}})
	if strings.Contains(rules("a_ro"), "942350") {
		t.Error("still let through")
	}

	// Nothing stays of a deleted site.
	if err := e.srv.Store.DeleteSite(1); err != nil {
		t.Fatal(err)
	}
	if ev, _ := e.srv.Store.WAFEvents("a_ro", 10); len(ev) != 0 {
		t.Error("events left")
	}
}

// Without the module the pages do not promise a filter.
func TestSiteWAFMissing(t *testing.T) {
	e, _ := shieldEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"a.ro"}, "kind": {"php"}})
	if _, a := e.get("/sites/1"); strings.Contains(a, `id="waf"`) {
		t.Error("shown")
	}
}
