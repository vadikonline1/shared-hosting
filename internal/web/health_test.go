package web

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/health"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestHealthCheck(t *testing.T) {
	e := newEnv(t)
	e.login()
	m := e.srv.Sites
	var notes []string
	m.Notify = func(s, b string) { notes = append(notes, s+"\n"+b) }

	// Sites without certificates: the server answers on 80, Cloudflare too.
	var local, public atomic.Int32
	serve := func(code *atomic.Int32) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(int(code.Load()))
			w.Write([]byte("salut " + r.Host))
		}))
		t.Cleanup(s.Close)
		return s.Listener.Addr().String()
	}
	local.Store(200)
	public.Store(200)
	la, pa := serve(&local), serve(&public)
	cf := netip.MustParseAddr("104.16.1.1")
	dns := map[string]netip.Addr{"unu.ro": cf, "blog.unu.ro": netip.MustParseAddr("203.0.113.7")}
	m.Health = &health.Prober{
		PublicIP: m.PublicIP, CFRanges: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("104.16.0.0/13")} },
		Assigned: func(netip.Addr) bool { return false },
		Trace: func(context.Context, netip.Addr) []health.RouteHop {
			return []health.RouteHop{{TTL: 1, Addr: "10.9.8.7", MS: 1.5}}
		},
		Lookup: func(_ context.Context, h string) ([]netip.Addr, error) {
			if a, ok := dns[h]; ok {
				return []netip.Addr{a}, nil
			}
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		},
		Dial: func(ctx context.Context, addr string, isLocal bool) (net.Conn, error) {
			if !strings.HasSuffix(addr, ":80") {
				// TLS to a plain server fails after connecting.
				return new(net.Dialer).DialContext(ctx, "tcp", pa)
			}
			if isLocal {
				return new(net.Dialer).DialContext(ctx, "tcp", la)
			}
			return new(net.Dialer).DialContext(ctx, "tcp", pa)
		},
	}

	e.post("/sites", url.Values{"domain": {"unu.ro"}, "kind": {"static"}})
	e.post("/sites", url.Values{"domain": {"doi.ro"}, "kind": {"static"}})
	if _, err := m.AddHost(t.Context(), 1, "blog.unu.ro", false); err != nil {
		t.Fatal(err)
	}
	get := func(host string) sites.HealthHost {
		t.Helper()
		l, err := m.HealthHosts()
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range l {
			if h.Host == host {
				return h
			}
		}
		t.Fatalf("%s not listed", host)
		return sites.HealthHost{}
	}
	check := func(host string) string {
		_, body := e.post("/health/check", url.Values{"host": {host}})
		return body
	}

	if _, body := e.get("/health"); !strings.Contains(body, "neverificat") || !strings.Contains(body, "blog.unu.ro") {
		t.Fatal("domains not listed before the first check")
	}
	check("")
	if get("unu.ro").State != health.OK || get("blog.unu.ro").State != health.OK {
		t.Fatalf("unu %+v blog %+v", get("unu.ro"), get("blog.unu.ro"))
	}
	// Never pointed here: shown, but nobody is told.
	check("doi.ro")
	if h := get("doi.ro"); h.State != sites.StateSetup || h.Fails != 0 || len(notes) != 0 {
		t.Fatalf("doi.ro %+v, notes %q", h, notes)
	}

	// Cloudflare cannot reach the server: the second failure is reported,
	// once, with the way and the wrong address found in Cloudflare.
	public.Store(522)
	m.Store.SetSetting(sites.SettingCFToken, "tok")
	e.dns.records["unu.ro"] = "198.51.100.4"
	check("unu.ro")
	if h := get("unu.ro"); !h.Pending() || len(notes) != 0 {
		t.Fatalf("first failure: %+v %q", h, notes)
	}
	check("unu.ro")
	body := check("unu.ro")
	if len(notes) != 1 {
		t.Fatalf("notes = %q", notes)
	}
	for _, want := range []string{"unu.ro: problemă între Cloudflare și server", "522", "✅ Pagina", "❌ Cloudflare → server", "10.9.8.7", "198.51.100.4"} {
		if !strings.Contains(notes[0], want) {
			t.Errorf("notification lacks %q:\n%s", want, notes[0])
		}
	}
	if !strings.Contains(body, `class="nav-count">1<`) || !strings.Contains(body, "10.9.8.7") || !strings.Contains(body, "DOWN") {
		t.Error("page does not show the problem")
	}
	public.Store(200)
	check("unu.ro")
	if len(notes) != 2 || !strings.Contains(notes[1], "unu.ro merge din nou") || get("unu.ro").Alerted {
		t.Fatalf("recovery: %q", notes)
	}

	// The whole server fails: one message for all.
	local.Store(500)
	check("")
	check("")
	if len(notes) != 3 || !strings.Contains(notes[2], "3 site-uri nu merg") {
		t.Fatalf("notes = %q", notes[2:])
	}
	local.Store(200)
	check("")
	if len(notes) != 4 {
		t.Fatalf("notes = %q", notes[3:])
	}
	// DNS that used to work and disappears is reported.
	delete(dns, "blog.unu.ro")
	check("blog.unu.ro")
	check("blog.unu.ro")
	if len(notes) != 5 || !strings.Contains(notes[4], "nu are înregistrare DNS") {
		t.Fatalf("notes = %q", notes[4:])
	}

	// Options.
	e.post("/sites/1/health", url.Values{"host": {"blog.unu.ro"}, "path": {"/status"}})
	if h := get("blog.unu.ro"); !h.Off || h.Path != "/status" || h.Alerted {
		t.Fatalf("options: %+v", h)
	}
	if _, body := e.post("/sites/1/health", url.Values{"host": {"unu.ro"}, "path": {"http://x"}, "on": {"1"}}); !strings.Contains(body, "cale de pe site") {
		t.Error("full URL accepted")
	}
	// A domain of another site is refused.
	e.post("/sites/1/health", url.Values{"host": {"doi.ro"}, "path": {"/x"}})
	if get("doi.ro").Off {
		t.Error("changed another site's domain")
	}
	e.post("/health/settings", url.Values{"every": {"15"}})
	if m.HealthMinutes() != 15 {
		t.Error("interval not saved")
	}
	if e.post("/health/settings", url.Values{"every": {"7"}}); m.HealthMinutes() != 15 {
		t.Error("odd interval saved")
	}

	// A client sees and checks only their own sites.
	uid, err := m.Store.CreateUser("ana", "x", store.RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	m.Store.SetUserSites(uid, []int64{2})
	u, _ := m.Store.User(uid)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/health", nil)
	e.srv.healthPage(rec, req.WithContext(context.WithValue(req.Context(), userKey, u)))
	if b := rec.Body.String(); !strings.Contains(b, "doi.ro") || strings.Contains(b, "unu.ro") || strings.Contains(b, "/health/settings") {
		t.Error("client sees other sites or the settings")
	}

	// A removed domain leaves nothing behind.
	h, _ := m.Store.SiteHosts(1)
	if err := m.DeleteHost(t.Context(), 1, h[0].ID, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	m.HealthLoop(ctx) // stops at once
	if _, err := m.Store.SitesHealth(); err != nil {
		t.Fatal(err)
	}
}
