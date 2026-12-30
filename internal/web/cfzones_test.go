package web

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
)

const oldIP = "198.51.100.9"

// oldHosting is a domain as a cPanel host leaves it.
func oldHosting(e *cfEnv) {
	e.cf.put("", "A", "ex.ro", oldIP, "proxied", true)
	e.cf.put("", "AAAA", "ex.ro", "2001:db8::9")
	e.cf.put("", "CNAME", "www.ex.ro", "ex.ro", "proxied", true)
	e.cf.put("", "CNAME", "mail.ex.ro", "ex.ro")
	e.cf.put("", "CNAME", "ftp.ex.ro", "ex.ro")
	e.cf.put("", "MX", "ex.ro", "ex.ro", "priority", 0)
	e.cf.put("", "TXT", "ex.ro", `"v=spf1 a mx ~all"`)
	e.cf.put("", "TXT", "ex.ro", `"google-site-verification=abc"`)
	e.cf.put("", "A", "blog.ex.ro", oldIP)
	e.cf.put("", "CNAME", "shop.ex.ro", "shops.myshopify.com")
}

// at is every record of the types at a name.
func (e *cfEnv) at(name string, types ...string) string {
	e.cf.mu.Lock()
	defer e.cf.mu.Unlock()
	var out []string
	for i := 1; i <= e.cf.n; i++ {
		for id, o := range e.cf.recs {
			if id == "r"+strconv.Itoa(i) && o["name"] == name && strings.Contains(" "+strings.Join(types, " ")+" ", " "+o["type"].(string)+" ") {
				out = append(out, o["type"].(string)+" "+o["content"].(string))
			}
		}
	}
	return strings.Join(out, ", ")
}

func (e *cfEnv) wantAt(name, content string, types ...string) {
	e.t.Helper()
	if got := e.at(name, types...); got != content {
		e.t.Fatalf("%s: %q, want %q", name, got, content)
	}
}

func TestCFImportList(t *testing.T) {
	e := newCFEnv(t)
	oldHosting(e)
	e.cf.zones["gol.ro"] = "z2"
	_, body := e.get("/settings/cloudflare")
	for _, w := range []string{"ex.ro", "gol.ro", oldIP, "10 înregistrări DNS", `name="zone" value="z1"`} {
		if !strings.Contains(body, w) {
			t.Fatalf("list without %q", w)
		}
	}
	before := e.cf.calls["POST"] + e.cf.calls["PATCH"] + e.cf.calls["DELETE"] + e.cf.calls["PUT"]
	_, body = e.get("/settings/cloudflare/import?zone=z1")
	for _, w := range []string{"A " + oldIP + ", AAAA 2001:db8::9", "A 203.0.113.7", "CNAME ex.ro", "blog.ex.ro", "shop.ex.ro", "ftp.ex.ro"} {
		if !strings.Contains(body, w) {
			t.Fatalf("plan without %q:\n%s", w, body)
		}
	}
	if strings.Contains(body, `value="mail.ex.ro"`) {
		t.Fatal("mail offered as a site")
	}
	if n := e.cf.calls["POST"] + e.cf.calls["PATCH"] + e.cf.calls["DELETE"] + e.cf.calls["PUT"]; n != before {
		t.Fatal("the plan changed something")
	}
	if _, body := e.get("/settings"); !strings.Contains(body, `data-load="/settings/cloudflare"`) || !strings.Contains(body, "Zone WAF") {
		t.Fatal("settings page")
	}
	if _, body := e.get("/settings/cloudflare/import"); !strings.Contains(body, "bifează domeniile") {
		t.Fatal("nothing chosen")
	}
}

func TestCFImport(t *testing.T) {
	e := newCFEnv(t)
	oldHosting(e)
	_, body := e.post("/settings/cloudflare/import", url.Values{"zone": {"z1"}, "name_z1": {"ex.ro"}, "kind_z1": {"php"}, "dns_z1": {"1"},
		"proxied_z1": {"1"}, "sub_z1": {"blog.ex.ro", "strain.ro", "ex.ro"}, "protect": {"1"}})
	if !strings.Contains(body, "Importate în panel: ex.ro") {
		t.Fatalf("import: %s", body[strings.Index(body, "flash"):][:600])
	}
	e.wantAt("ex.ro", "A 203.0.113.7", "A", "AAAA", "CNAME")
	e.wantAt("www.ex.ro", "A 203.0.113.7", "A", "AAAA", "CNAME")
	e.wantAt("blog.ex.ro", "A 203.0.113.7", "A", "AAAA", "CNAME")
	// The old server keeps what was not moved.
	e.wantAt("mail.ex.ro", "A "+oldIP+", AAAA 2001:db8::9", "A", "AAAA", "CNAME")
	e.wantAt("ftp.ex.ro", "A "+oldIP+", AAAA 2001:db8::9", "A", "AAAA", "CNAME")
	e.wantAt("ex.ro", "MX mail.ex.ro", "MX")
	e.wantAt("shop.ex.ro", "CNAME shops.myshopify.com", "CNAME")
	if !strings.Contains(e.at("ex.ro", "TXT"), "google-site-verification") {
		t.Fatal("TXT lost")
	}
	if hosts, _ := e.srv.Store.SiteHosts(1); len(hosts) != 1 || hosts[0].Host != "blog.ex.ro" || hosts[0].CFZone != "z1" {
		t.Fatalf("hosts %+v", hosts)
	}
	if site, _ := e.srv.Store.Site(1); site.CFZone != "z1" || !site.CFProxied {
		t.Fatalf("site %+v", site)
	}
	if rel, _ := e.srv.Store.ReleasedDNS(1); len(rel) != 0 {
		t.Fatalf("released %v", rel)
	}
	e.settled()
	if e.cf.set["ssl"] != "full" {
		t.Fatal("SSL mode still " + e.cf.set["ssl"])
	}
	if len(e.cf.rules["z1 http_request_firewall_custom"]) != 3 {
		t.Fatalf("rules: %v", e.cf.rules)
	}
	// The records from before can be downloaded.
	if _, txt := e.get("/settings/cloudflare/before/z1"); !strings.Contains(txt, "ex.ro.\t1\tIN\tA\t"+oldIP+" ; cf_tags=cf-proxied:true") || !strings.Contains(txt, "MX\t0 ex.ro.") {
		t.Fatalf("before: %s", txt)
	}
	if _, body := e.get("/settings/cloudflare"); !strings.Contains(body, "sincronizat") || strings.Contains(body, `type="checkbox" name="zone" value="z1"`) {
		t.Fatal("still offered")
	}
}

// A site made first and synced without overwriting leads elsewhere until the
// import takes it over, with its mail.
func TestCFImportLinkedWithMail(t *testing.T) {
	e := newCFEnv(t)
	oldHosting(e)
	e.post("/settings/cloudflare/import", url.Values{"zone": {"z1"}, "name_z1": {"ex.ro"}, "kind_z1": {"static"}, "dns_z1": {"0"}})
	e.wantAt("ex.ro", "A "+oldIP+", AAAA 2001:db8::9", "A", "AAAA")
	e.post("/dns/sync", url.Values{})
	e.wantAt("ex.ro", "A "+oldIP+", AAAA 2001:db8::9", "A", "AAAA")
	if _, body := e.get("/settings/cloudflare"); !strings.Contains(body, "duce în altă parte") {
		t.Fatal("list")
	}
	_, body := e.post("/settings/cloudflare/import", url.Values{"zone": {"z1"}, "name_z1": {"ex.ro"}, "mail_z1": {"1"}})
	if !strings.Contains(body, "Importate în panel") {
		t.Fatalf("%s", body[strings.Index(body, "flash"):][:600])
	}
	e.wantAt("ex.ro", "A 203.0.113.7", "A", "AAAA")
	e.wantAt("www.ex.ro", "A 203.0.113.7", "A", "AAAA", "CNAME")
	e.wantAt("mail.ex.ro", "A 203.0.113.7", "A", "AAAA", "CNAME")
	e.wantAt("ex.ro", "MX panel.host.ro", "MX")
	if txt := e.at("ex.ro", "TXT"); !strings.Contains(txt, "ip4:203.0.113.7") || strings.Contains(txt, "v=spf1 a mx") || !strings.Contains(txt, "google-site") {
		t.Fatalf("TXT %s", txt)
	}
	if rel, _ := e.srv.Store.ReleasedDNS(1); len(rel) != 0 {
		t.Fatalf("released %v", rel)
	}
	e.settled()
	if len(e.cf.rules) != 0 {
		t.Fatal("rules without being asked")
	}
}

func TestCFImportRefusesLocalAddress(t *testing.T) {
	e := newCFEnv(t)
	oldHosting(e)
	e.post("/settings", url.Values{"section": {"ip"}, "public_ip": {"10.130.70.20"}})
	if _, body := e.get("/settings/cloudflare/import?zone=z1"); !strings.Contains(body, "rețeaua locală") {
		t.Fatal("plan with a local address")
	}
	_, body := e.post("/settings/cloudflare/import", url.Values{"zone": {"z1"}, "name_z1": {"ex.ro"}})
	if !strings.Contains(body, "rețeaua locală") {
		t.Fatal("imported with a local address")
	}
	e.wantAt("ex.ro", "A "+oldIP+", AAAA 2001:db8::9", "A", "AAAA")
	if list, _ := e.srv.Store.Sites(); len(list) != 0 {
		t.Fatal("site made")
	}
}

func TestCFProtect(t *testing.T) {
	e := newCFEnv(t)
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}, "cf_proxied": {"1"}, "panel_alias": {"1"}})
	waf, rate := "z1 http_request_firewall_custom", "z1 http_ratelimit"
	mine := map[string]any{"id": "m1", "ref": "m1", "action": "skip", "expression": "ip.src eq 192.0.2.5", "description": "biroul"}
	e.cf.rules = map[string][]map[string]any{waf: {mine}, rate: {{"id": "m2", "ref": "m2", "action": "block", "expression": "true"}}}

	e.post("/settings/cloudflare/protect/save", url.Values{"attacks": {"1"}, "xmlrpc": {"1"}, "login": {"1"}, "bots": {"1"}, "ratelimit": {"1"},
		"https": {"1"}, "browser": {"1"}, "headers": {"1"}, "cache": {"1"}, "speed": {"1"}, "country_mode": {"only"}, "countries": {"ro, md"}, "apply": {"1"}})
	list := e.cf.rules[waf]
	if len(list) != 5 || list[0]["id"] != "m1" {
		t.Fatalf("custom rules: %v", list)
	}
	for _, r := range list[1:] {
		x := r["expression"].(string)
		if !strings.HasPrefix(r["ref"].(string), "hpanel_") || !strings.Contains(x, "ip.src ne 203.0.113.7") || !strings.Contains(x, "/.well-known/") ||
			strings.Count(x, "(") != strings.Count(x, ")") {
			t.Fatalf("rule %v", r)
		}
	}
	if x := list[4]["expression"].(string); !strings.HasPrefix(x, `not ip.src.country in {"RO" "MD"}`) {
		t.Fatal(x)
	}
	if x := list[2]["expression"].(string); !strings.Contains(x, `"panel.ex.ro" "admin.ex.ro"`) {
		t.Fatalf("the panel is challenged: %s", x)
	}
	if len(e.cf.rules[rate]) != 1 {
		t.Fatal("rate limit over the user's own")
	}
	if e.cf.set["min_tls_version"] != "1.2" || e.cf.set["always_use_https"] != "on" || e.cf.set["ssl"] != "full" {
		t.Fatalf("%v", e.cf.set)
	}
	st := e.srv.Sites.CFProtectState("z1")
	if !st.On() || len(st.Problems) != 1 || !strings.Contains(st.Problems[0], "limită la autentificare") {
		t.Fatalf("%+v", st)
	}
	// Again: nothing to write.
	before := e.cf.calls["POST"] + e.cf.calls["PATCH"] + e.cf.calls["PUT"] + e.cf.calls["DELETE"]
	e.post("/settings/cloudflare/protect/apply", url.Values{"zone": {"z1"}})
	if n := e.cf.calls["POST"] + e.cf.calls["PATCH"] + e.cf.calls["PUT"] + e.cf.calls["DELETE"]; n != before {
		t.Fatalf("%d writes without a change", n-before)
	}

	e.post("/settings/cloudflare/protect/redirect", url.Values{"zone": {"z1"}, "to": {"root"}})
	if r := e.cf.rules["z1 http_request_dynamic_redirect"]; len(r) != 1 || !strings.Contains(r[0]["expression"].(string), `http.host eq "www.ex.ro"`) {
		t.Fatalf("redirect %v", r)
	}
	e.post("/settings/cloudflare/protect/attack", url.Values{"zone": {"z1"}, "on": {"1"}})
	if e.cf.set["security_level"] != "under_attack" {
		t.Fatal("under attack")
	}
	e.post("/settings/cloudflare/protect/attack", url.Values{"zone": {"z1"}, "on": {"0"}})
	if e.cf.set["security_level"] != "medium" {
		t.Fatal("still under attack")
	}
	e.post("/settings/cloudflare/protect/purge", url.Values{"zone": {"z1"}})
	if e.cf.calls["purge"] != 1 {
		t.Fatal("purge")
	}

	// Out again: the user's rules and settings are as before.
	e.post("/settings/cloudflare/protect/remove", url.Values{"zone": {"z1"}})
	if len(e.cf.rules[waf]) != 1 || len(e.cf.rules[rate]) != 1 || e.cf.set["min_tls_version"] != "1.0" || e.cf.set["always_use_https"] != "off" || e.cf.set["ssl"] != "full" {
		t.Fatalf("%v %v", e.cf.rules, e.cf.set)
	}
	if e.srv.Sites.CFProtectState("z1").On() {
		t.Fatal("still on")
	}
}

func TestCFProtectMissingPermission(t *testing.T) {
	e := newCFEnv(t)
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}, "cf_proxied": {"1"}})
	e.cf.deny = "/rulesets/"
	_, body := e.post("/settings/cloudflare/protect/apply", url.Values{"zone": {"z1"}})
	if !strings.Contains(body, "Zone WAF") || !strings.Contains(body, "Cache Rules") {
		t.Fatal("the missing permissions are not named")
	}
	if e.cf.set["always_use_https"] != "on" {
		t.Fatal("the rest was not applied")
	}
	if _, body := e.post("/settings/cloudflare/protect/save", url.Values{"country_mode": {"from"}, "countries": {"Romania"}}); !strings.Contains(body, "cod de țară") {
		t.Fatal("country")
	}
	if !cloudflare.NoPermission(&cloudflare.APIError{Status: 403}) {
		t.Fatal("NoPermission")
	}
}
