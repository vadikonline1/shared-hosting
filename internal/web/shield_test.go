package web

import (
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/shield"
)

// fromIP sends every request as if OpenLiteSpeed forwarded it for an address.
type fromIP string

func (f fromIP) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", string(f))
	return http.DefaultTransport.RoundTrip(r)
}

func shieldEnv(t *testing.T) (*env, *shield.Engine) {
	e := newEnv(t)
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "run"), 0o700)
	e.srv.Shield = &shield.Engine{Store: e.srv.Store, Paths: shield.NewPaths(d, d)}
	e.c.Transport = fromIP("198.51.100.20")
	return e, e.srv.Shield
}

func TestShieldPage(t *testing.T) {
	e, sh := shieldEnv(t)
	e.login()
	if code, body := e.get("/shield"); code != 200 || !strings.Contains(body, "Niciun IP blocat") || !strings.Contains(body, "30 de minute") {
		t.Fatalf("page: %d", code)
	}
	banned := func(ip string) bool {
		b, err := e.srv.Store.IPBanOf(ip)
		if err != nil {
			t.Fatal(err)
		}
		return b != nil && b.Firewall
	}
	op := func(name string, v url.Values, want string) {
		t.Helper()
		if code, body := e.post("/shield/"+name, v); code != 200 || !strings.Contains(body, want) {
			t.Fatalf("%s %v: %d, lacks %q", name, v, code, want)
		}
	}

	op("block", url.Values{"ip": {"203.0.113.9"}, "minutes": {"30"}, "note": {"<b>x</b>"}}, "Blocat: 203.0.113.9")
	if b, _ := e.srv.Store.IPBanOf("203.0.113.9"); b == nil || time.Until(b.Until) > 31*time.Minute || time.Until(b.Until) < 29*time.Minute {
		t.Fatalf("ban: %+v", b)
	}
	if _, body := e.get("/shield"); strings.Contains(body, "<b>x</b>") {
		t.Fatal("note not escaped")
	}
	// The administrator cannot lock out their own address, alone or in a network.
	op("block", url.Values{"ip": {"198.51.100.0/24"}, "minutes": {"0"}}, "conține IP-ul tău")
	op("block", url.Values{"ip": {"198.51.100.20"}, "minutes": {"0"}}, "conține IP-ul tău")
	op("block", url.Values{"ip": {"0.0.0.0/0"}, "minutes": {"0"}}, "alert")
	op("block", url.Values{"ip": {"1.2.3.4; flush ruleset"}, "minutes": {"0"}}, "alert")
	if n, _ := e.srv.Store.IPBans(time.Now()); len(n) != 1 {
		t.Fatalf("bans: %+v", n)
	}
	if !sh.Allowed(netip.MustParseAddr("198.51.100.20")) {
		t.Fatal("administrator's address not on the allow list")
	}

	op("unblock", url.Values{"ip": {"203.0.113.9"}}, "Deblocat")
	if banned("203.0.113.9") {
		t.Fatal("still banned")
	}
	op("block", url.Values{"ip": {"203.0.113.9"}, "minutes": {"0"}}, "permanent")
	op("block", url.Values{"ip": {"203.0.114.0/24"}, "minutes": {"0"}}, "203.0.114.0/24")
	op("unblock-all", url.Values{}, "au fost șterse (2)")
	if banned("203.0.113.9") || banned("203.0.114.0/24") {
		t.Fatal("still banned after unblock all")
	}

	// Allowing a blocked address unblocks it.
	op("block", url.Values{"ip": {"203.0.113.9"}, "minutes": {"0"}}, "Blocat")
	op("allow", url.Values{"ip": {"203.0.113.9"}, "note": {"birou"}}, "birou")
	if banned("203.0.113.9") || !sh.Allowed(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("allow did not take effect")
	}
	op("disallow", url.Values{"ip": {"203.0.113.9"}}, "Scos")
	if sh.Allowed(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("still allowed")
	}

	op("mode", url.Values{"mode": {"monitor"}}, "doar înregistrează")
	if sh.Settings().Mode != shield.ModeMonitor {
		t.Fatal("mode not saved")
	}
	op("mode", url.Values{"mode": {"block"}}, "blochează atacurile")

	// Rules: all fields are posted.
	v := url.Values{"step0": {"10"}, "step1": {"20"}, "step2": {"30"}, "retry": {"7"}, "forget": {"5"}, "notify": {"1"}}
	for _, r := range shield.Rules {
		v.Set("max_"+r.Key, "9")
		v.Set("win_"+r.Key, "120")
		v.Set("on_"+r.Key, "1")
	}
	v.Del("on_web_404")
	op("rules", v, "Regulile au fost salvate")
	set := sh.Settings()
	if !slices.Equal(set.Steps, []int{10, 20, 30}) || set.Retry != 7 || set.Forget != 5 || set.Rules["ssh"].Max != 9 || set.HideFiles || set.Rules["web_404"].On {
		t.Fatalf("rules: %+v", set)
	}
	v.Set("step2", "5")
	op("rules", v, "cel puțin cât cea dinainte")
	op("rules-reset", url.Values{}, "valorile inițiale")
	if !slices.Equal(sh.Settings().Steps, shield.Defaults().Steps) {
		t.Fatal("rules not reset")
	}
	if code, _ := e.post("/shield/nope", url.Values{}); code != 404 {
		t.Fatalf("unknown op: %d", code)
	}
	if code, _ := e.post("/shield/unblock-all", url.Values{"csrf": {"forged"}}); code != 403 {
		t.Fatalf("forged CSRF: %d", code)
	}
}

func TestShieldAdminOnly(t *testing.T) {
	e, sh := shieldEnv(t)
	e.login()
	e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}, "role": {"client"}})
	ion := e.as()
	ion.c.Transport = fromIP("198.51.100.66")
	ion.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	if code, _ := ion.get("/shield"); code != 403 {
		t.Fatalf("client GET: %d", code)
	}
	if code, _ := ion.post("/shield/unblock-all", url.Values{}); code != 403 {
		t.Fatalf("client POST: %d", code)
	}
	if sh.Allowed(netip.MustParseAddr("198.51.100.66")) {
		t.Fatal("a client's address went on the allow list")
	}
}
