package shield

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

func newEngine(t *testing.T) (*Engine, *time.Time) {
	t.Helper()
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "run"), 0o700)
	st, err := store.Open(filepath.Join(d, "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now().Truncate(time.Second)
	e := &Engine{Store: st, Paths: NewPaths(d, d), Now: func() time.Time { return now }}
	return e, &now
}

func (e *Engine) desired(t *testing.T) Desired {
	t.Helper()
	var d Desired
	b, err := os.ReadFile(e.Paths.Desired)
	if err != nil || json.Unmarshal(b, &d) != nil {
		t.Fatalf("desired: %v %s", err, b)
	}
	return d
}

func attack(e *Engine, ip, rule string, n int) {
	for i := 0; i < n; i++ {
		e.Observe(Event{IP: netip.MustParseAddr(ip), Rule: rule, Detail: "test"})
	}
}

func TestLadder(t *testing.T) {
	e, now := newEngine(t)
	const ip = "203.0.113.5"
	attack(e, ip, "ssh", 4)
	if b, _ := e.Store.IPBanOf(ip); b != nil {
		t.Fatal("blocked under the limit")
	}
	*now = now.Add(11 * time.Minute) // the window has passed
	attack(e, ip, "ssh", 4)
	if b, _ := e.Store.IPBanOf(ip); b != nil {
		t.Fatal("old offences still counted")
	}
	for i, want := range []time.Duration{30 * time.Minute, 4 * time.Hour, 24 * time.Hour, 0} {
		attack(e, ip, "ssh", 5)
		b, _ := e.Store.IPBanOf(ip)
		if b == nil || !b.Firewall || b.Level != i+1 {
			t.Fatalf("step %d: %+v", i+1, b)
		}
		if want == 0 {
			if !b.Permanent() {
				t.Fatalf("last step not permanent: %+v", b)
			}
			break
		}
		if got := b.Until.Sub(*now); got != want {
			t.Fatalf("step %d: %v", i+1, got)
		}
		// Log lines still arriving do not climb the ladder.
		attack(e, ip, "ssh", 20)
		if b2, _ := e.Store.IPBanOf(ip); b2.Level != i+1 {
			t.Fatal("climbed while blocked")
		}
		*now = now.Add(want + time.Minute)
	}
	if err := e.Unblock(ip); err != nil {
		t.Fatal(err)
	}
	attack(e, ip, "ssh", 5)
	if b, _ := e.Store.IPBanOf(ip); b == nil || b.Level != 1 {
		t.Fatalf("not from the first step after unblocking: %+v", b)
	}
	if n, err := e.UnblockAll(); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if d := e.desired(t); len(d.Bans) != 0 || !d.Enabled {
		t.Fatalf("%+v", d)
	}
	// Forgotten after 30 quiet days.
	attack(e, ip, "ssh", 5)
	*now = now.AddDate(0, 0, 31)
	attack(e, ip, "ssh", 5)
	if b, _ := e.Store.IPBanOf(ip); b == nil || b.Level != 1 {
		t.Fatalf("%+v", b)
	}
}

func TestRetryWhileBlocked(t *testing.T) {
	e, now := newEngine(t)
	const ip = "203.0.113.5"
	report := func(n int64) {
		b, _ := json.Marshal(State{At: *now, Hits: map[string]int64{ip: n}})
		os.WriteFile(e.Paths.State, b, 0o600)
		e.ingest()
	}
	attack(e, ip, "ssh", 5)
	*now = now.Add(15 * time.Minute)
	report(10)
	report(5000)
	if b, _ := e.Store.IPBanOf(ip); b.Permanent() {
		t.Fatal("permanent from the first step")
	}
	*now = now.Add(time.Hour)
	attack(e, ip, "ssh", 5)
	*now = now.Add(5 * time.Hour)
	attack(e, ip, "ssh", 5) // third step: 24 hours
	report(100)             // the first minutes do not count
	*now = now.Add(11 * time.Minute)
	report(120)
	report(140)
	if b, _ := e.Store.IPBanOf(ip); b.Permanent() || b.Level != 3 {
		t.Fatalf("%+v", b)
	}
	report(150)
	if b, _ := e.Store.IPBanOf(ip); !b.Permanent() || b.Rule != "retry" {
		t.Fatalf("still trying, not permanent: %+v", b)
	}
}

func TestAllowList(t *testing.T) {
	e, now := newEngine(t)
	if err := e.Allow(netip.MustParsePrefix("203.0.113.0/24"), "birou"); err != nil {
		t.Fatal(err)
	}
	attack(e, "203.0.113.5", "ssh", 50)
	// Cloudflare and private lists of the firewall rules.
	attack(e, "104.16.1.1", "web_attack", 50)
	e.Store.AddFirewallRule(store.FirewallRule{Port: 22, Proto: "tcp", Source: "198.51.100.7/32"})
	e.Sync()
	attack(e, "198.51.100.7", "ssh", 50)
	e.SeenAdmin("admin", "192.0.2.9")
	attack(e, "192.0.2.9", "web_attack", 50)
	if bans, _ := e.Store.IPBans(*now); len(bans) != 0 {
		t.Fatalf("allowed addresses blocked: %+v", bans)
	}
	if err := e.Block(netip.MustParsePrefix("203.0.113.5/32"), 0, ""); err == nil {
		t.Fatal("manual ban of an allowed address")
	}
	// Allowing lifts existing bans.
	attack(e, "192.0.2.77", "ssh", 5)
	if err := e.Allow(netip.MustParsePrefix("192.0.2.77/32"), ""); err != nil {
		t.Fatal(err)
	}
	if bans, _ := e.Store.IPBans(*now); len(bans) != 0 {
		t.Fatalf("%+v", bans)
	}
	// The administrator's address expires, one added by hand does not.
	*now = now.Add(8 * 24 * time.Hour)
	e.Sync()
	list, _ := e.Store.Allows(*now)
	if len(list) != 2 {
		t.Fatalf("%+v", list)
	}
	d := e.desired(t)
	if !slices.Contains(d.Allow, "203.0.113.0/24") || !slices.Contains(d.Allow, "104.16.0.0/13") || !slices.Contains(d.Allow, "127.0.0.0/8") {
		t.Fatalf("%v", d.Allow)
	}
}

func TestModes(t *testing.T) {
	e, now := newEngine(t)
	s := e.Settings()
	s.Mode = ModeMonitor
	e.SaveSettings(s)
	attack(e, "203.0.113.5", "ssh", 20)
	if bans, _ := e.Store.IPBans(*now); len(bans) != 0 {
		t.Fatal("blocked in monitor mode")
	}
	ev, _ := e.Store.ShieldEvents("", 10)
	if len(ev) != 1 || ev[0].Action != "monitor" {
		t.Fatalf("%+v", ev)
	}
	s.Mode = ModeOff
	e.SaveSettings(s)
	attack(e, "203.0.113.6", "ssh", 20)
	if ev, _ := e.Store.ShieldEvents("", 10); len(ev) != 1 {
		t.Fatal("recorded while off")
	}
	if e.desired(t).Enabled {
		t.Fatal("kernel still enabled")
	}
	s.Mode = ModeBlock
	r := s.Rules["ssh"]
	r.On = false
	s.Rules["ssh"] = r
	e.SaveSettings(s)
	attack(e, "203.0.113.7", "ssh", 20)
	if bans, _ := e.Store.IPBans(*now); len(bans) != 0 {
		t.Fatal("disabled rule blocked")
	}
}

func TestIPv6AndDistinct(t *testing.T) {
	e, _ := newEngine(t)
	// One attacker moving inside its /64.
	for i := 1; i <= 5; i++ {
		attack(e, fmt.Sprintf("2001:db8:1:2::%d", i), "ssh", 1)
	}
	d := e.desired(t)
	if len(d.Bans) != 1 || d.Bans[0].IP != "2001:db8:1:2::" {
		t.Fatalf("%+v", d.Bans)
	}
	if err := e.Unblock("2001:db8:1:2::3"); err != nil {
		t.Fatal(err)
	}
	if d := e.desired(t); len(d.Bans) != 0 {
		t.Fatalf("%+v", d.Bans)
	}
	ip := netip.MustParseAddr("203.0.113.5")
	for i := 0; i < 500; i++ {
		e.Observe(Event{IP: ip, Rule: "web_scan", Distinct: "same"})
	}
	if b, _ := e.Store.IPBanOf(ip.String()); b != nil {
		t.Fatal("one broken link reloaded is not a scan")
	}
	for i := 0; i < 40; i++ {
		e.Observe(Event{IP: ip, Rule: "web_scan", Distinct: fmt.Sprint(i)})
	}
	if b, _ := e.Store.IPBanOf(ip.String()); b == nil {
		t.Fatal("scan not blocked")
	}
	attack(e, "203.0.113.9", "web_flood", 1499)
	if b, _ := e.Store.IPBanOf("203.0.113.9"); b != nil {
		t.Fatal("flood too early")
	}
	attack(e, "203.0.113.9", "web_flood", 1)
	if b, _ := e.Store.IPBanOf("203.0.113.9"); b == nil {
		t.Fatal("flood not blocked")
	}
}

func TestKernelCaught(t *testing.T) {
	e, now := newEngine(t)
	e.Sync()
	put := func(c ...Caught) {
		b, _ := json.Marshal(State{At: *now, Caught: c})
		os.WriteFile(e.Paths.State, b, 0o600)
	}
	old := Caught{IP: "203.0.113.4", Rule: "port_scan", At: now.Add(-5 * time.Minute).Unix()}
	put(old, Caught{IP: "203.0.113.5", Rule: "port_scan", At: now.Unix()}, Caught{IP: "2001:db8::/64", Rule: "conn_flood", At: now.Unix()},
		Caught{IP: "104.16.1.1", Rule: "conn_flood", At: now.Unix()}, Caught{IP: "x", Rule: "port_scan", At: now.Unix()})
	e.ingest()
	bans, _ := e.Store.IPBans(*now)
	if len(bans) != 2 {
		t.Fatalf("%+v", bans)
	}
	// Unblocked by hand: the same report must not block it again.
	e.Unblock("203.0.113.5")
	e.ingest()
	if b, _ := e.Store.IPBanOf("203.0.113.5"); b != nil {
		t.Fatal("blocked again from an old report")
	}
}

func TestSearchBots(t *testing.T) {
	e, _ := newEngine(t)
	e.LookupAddr = func(_ context.Context, ip string) ([]string, error) {
		return []string{"crawl-1.googlebot.com."}, nil // anyone can set this
	}
	e.LookupHost = func(_ context.Context, h string) ([]string, error) { return []string{"203.0.113.10"}, nil }
	scan := func(ip string) {
		for i := 0; i < 40; i++ {
			e.Observe(Event{IP: netip.MustParseAddr(ip), Rule: "web_scan", Distinct: fmt.Sprint(i), Agent: "Mozilla/5.0 (compatible; Googlebot/2.1)"})
		}
	}
	scan("203.0.113.10")
	scan("203.0.113.11")
	for i := 0; i < 100; i++ {
		if b, _ := e.Store.IPBanOf("203.0.113.11"); b != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if b, _ := e.Store.IPBanOf("203.0.113.11"); b == nil {
		t.Fatal("false Googlebot not blocked")
	}
	if b, _ := e.Store.IPBanOf("203.0.113.10"); b != nil {
		t.Fatal("real Googlebot blocked")
	}
}

func TestReport(t *testing.T) {
	e, now := newEngine(t)
	until, blocked := e.Report(netip.MustParseAddr("203.0.113.5"), "login", "10 încercări")
	if !blocked || until.Sub(*now) != 30*time.Minute {
		t.Fatal(until, blocked)
	}
	if w := Web(e.Store, e.Paths); !slices.Equal(w.Deny, []string{"203.0.113.5"}) || !w.HideFiles || len(w.Trusted) < 20 {
		t.Fatalf("%+v", w)
	}
	e.SeenAdmin("admin", "192.0.2.9")
	if _, blocked := e.Report(netip.MustParseAddr("192.0.2.9"), "login", ""); blocked {
		t.Fatal("administrator blocked")
	}
}

func TestListRefresh(t *testing.T) {
	e, _ := newEngine(t)
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "x", 503)
			return
		}
		fmt.Fprint(w, "1.2.3.4\n5.6.7.0/24") // no final newline
	}))
	defer srv.Close()
	saved := Lists
	defer func() { Lists = saved }()
	Lists = []ListDef{{Key: "a", URLs: []string{srv.URL}, Every: time.Hour, On: true}}
	e.Sync()
	ls := e.lists()
	// Never touch the real Cloudflare from a test.
	b, _ := json.Marshal(map[string]ListStatus{"cloudflare": {Tried: time.Now()}})
	os.WriteFile(filepath.Join(ls.Dir, "status.json"), b, 0o600)
	s := e.Settings()
	ls.refresh(t.Context(), s, time.Now(), false)
	e.Sync()
	raw, _ := os.ReadFile(e.Paths.ListsFile)
	if string(raw) != "1.2.3.4/32\n5.6.7.0/24\n" || e.desired(t).Lists == "" {
		t.Fatalf("%q", raw)
	}
	// A failed download keeps the last good copy.
	fail = true
	ls.refresh(t.Context(), s, time.Now().Add(2*time.Hour), false)
	if got := ls.status()["a"]; got.Error == "" || got.Entries != 2 || len(ls.combined(s)) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestLeak(t *testing.T) {
	e, _ := newEngine(t)
	if err := e.Store.CreateSite(&store.Site{Domain: "app.ro", Slug: "app_ro", Kind: "proxy", PHPVersion: ""}); err != nil {
		t.Fatal(err)
	}
	body := "<!doctype html><title>App</title>"
	e.Fetch = func(context.Context, string, string) (int, []byte, error) { return 200, []byte(body), nil }
	told := ""
	e.Notify = func(title, _ string) { told = title }
	r, _ := ParseWeb(`"203.0.113.5|200|site_app_ro|GET /.env HTTP/1.1|x|"`)
	if e.checkLeak(t.Context(), r) {
		t.Fatal("an application's first page is not a leak")
	}
	body = "APP_KEY=base64:xxx\nDB_PASSWORD=secret\n"
	if !e.checkLeak(t.Context(), r) || !strings.Contains(told, "app.ro") {
		t.Fatal("leak not reported")
	}
}

func TestTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	os.WriteFile(p, []byte("old\n"), 0o600)
	got := make(chan string, 10)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go tail(ctx, p, func(l string) { got <- l })
	time.Sleep(200 * time.Millisecond)
	add := func(s string) {
		f, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		f.WriteString(s)
		f.Close()
	}
	want := func(s string) {
		t.Helper()
		select {
		case l := <-got:
			if l != s {
				t.Fatalf("got %q, want %q", l, s)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %q", s)
		}
	}
	add("one\ntw")
	want("one")
	add("o\n")
	want("two")
	add("last\n")
	os.Rename(p, p+".1")
	add("three\n")
	want("last")
	want("three")
}
