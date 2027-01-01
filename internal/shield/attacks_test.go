package shield

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

type attackEnv struct {
	*Engine
	t     *testing.T
	now   *time.Time
	site  *store.Site
	admin []string
	owner []string
}

func newAttackEnv(t *testing.T) *attackEnv {
	e, now := newEngine(t)
	x := &attackEnv{Engine: e, t: t, now: now, site: &store.Site{Domain: "unu.ro", Slug: "unu_ro", Kind: "php"}}
	if err := e.Store.CreateSite(x.site); err != nil {
		t.Fatal(err)
	}
	e.PanelURL = "https://panel"
	e.Notify = func(s, b string) { x.admin = append(x.admin, s+"\n"+b) }
	e.NotifySite = func(id int64, s, b string) {
		if id != x.site.ID {
			t.Errorf("site %d", id)
		}
		x.owner = append(x.owner, s+"\n"+b)
	}
	return x
}

func (x *attackEnv) req(ip, req string, status int) {
	x.webLine(fmt.Sprintf(`"%s|%d|site_unu_ro|%s HTTP/1.1|Mozilla/5.0|-"`, ip, status, req))
}

func (x *attackEnv) step(d time.Duration) {
	*x.now = x.now.Add(d)
	for _, f := range x.attackStep() {
		f()
	}
}

func (x *attackEnv) list() []store.SiteAttack {
	x.t.Helper()
	l, err := x.Store.Attacks(0, 100)
	if err != nil {
		x.t.Fatal(err)
	}
	return l
}

func (x *attackEnv) told(n int) {
	x.t.Helper()
	if len(x.admin) != n || len(x.owner) != n {
		x.t.Fatalf("want %d messages, admin: %q owner: %q", n, x.admin, x.owner)
	}
}

func TestSmallAttackIsOnlyListed(t *testing.T) {
	x := newAttackEnv(t)
	x.req("203.0.113.1", "GET /?id=1+union+select+1", 200)
	x.step(5 * time.Second)
	if l := x.list(); len(l) != 0 {
		t.Fatalf("one request under the limit: %+v", l)
	}
	x.req("203.0.113.1", "GET /?id=1+union+select+2", 200)
	x.step(5 * time.Second)
	l := x.list()
	if len(l) != 1 || l[0].Big || !l[0].Active() || l[0].Hits != 2 || l[0].IPs != 1 || l[0].Blocked != 1 || l[0].Kinds["web_attack"] != 2 || len(l[0].Samples) != 2 {
		t.Fatalf("%+v", l)
	}
	if !strings.HasPrefix(l[0].Samples[0], "GET /?id=1") {
		t.Fatalf("samples: %q", l[0].Samples)
	}
	x.step(quietSmall)
	if l := x.list(); l[0].Active() || !l[0].Ended.Equal(l[0].Last) {
		t.Fatalf("not over: %+v", l[0])
	}
	x.told(0)
}

func TestAlertAll(t *testing.T) {
	x := newAttackEnv(t)
	s := x.Settings()
	s.SiteAlert = AlertAll
	if err := x.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	x.req("203.0.113.1", "GET /.env", 404)
	x.req("203.0.113.1", "GET /.git/config", 404)
	x.req("203.0.113.1", "GET /.env", 404)
	x.step(5 * time.Second)
	x.told(1)
	x.step(quietSmall)
	x.told(2)
	if !strings.Contains(x.owner[1], "s-a oprit") {
		t.Fatal(x.owner[1])
	}
}

func TestBigAttackByAddresses(t *testing.T) {
	x := newAttackEnv(t)
	for i := 1; i <= bigIPs; i++ {
		x.req(fmt.Sprintf("203.0.113.%d", i), "GET /?f=../../../etc/passwd", 403)
		x.req(fmt.Sprintf("203.0.113.%d", i), "GET /evil-text?f=../../../etc/passwd", 403)
	}
	x.step(5 * time.Second)
	x.told(1)
	m := x.owner[0]
	for _, s := range []string{"Atac asupra unu.ro", "Atacuri web: cereri: 10", "Adrese atacatoare: 5, blocate: 5", "203.0.113.3"} {
		if !strings.Contains(m, s) {
			t.Errorf("lacks %q: %s", s, m)
		}
	}
	if strings.Contains(m, "evil-text") {
		t.Error("the attacker wrote in the message:", m)
	}
	if !strings.Contains(x.admin[0], "https://panel/attacks") {
		t.Error(x.admin[0])
	}

	// It goes on: no second message. A restart does not forget it.
	x.req("203.0.113.77", "GET /?f=../../../etc/passwd", 403)
	x.req("203.0.113.77", "GET /?f=../../../etc/passwd", 403)
	x.step(time.Minute)
	x.told(1)
	y := &attackEnv{Engine: &Engine{Store: x.Store, Paths: x.Paths, Now: x.Now, Notify: x.Notify, NotifySite: x.NotifySite}, t: t, now: x.now, site: x.site}
	y.step(5 * time.Second)
	x.told(1)
	y.step(quietBig)
	x.told(2)
	l := x.list()
	if len(l) != 1 || l[0].Active() || l[0].IPs != 6 || l[0].Hits != 12 {
		t.Fatalf("%+v", l)
	}
	if !strings.Contains(x.admin[1], "s-a oprit") || !strings.Contains(x.admin[1], "Adrese atacatoare: 6") {
		t.Fatal(x.admin[1])
	}
}

// Many addresses that each stay under the limit.
func TestDistributedGuessing(t *testing.T) {
	x := newAttackEnv(t)
	for i := 0; i < bigHits; i++ {
		x.req(fmt.Sprintf("198.51.100.%d", i), "POST /wp-login.php", 200)
	}
	x.step(5 * time.Second)
	x.told(1)
	if l := x.list(); len(l) != 1 || !l[0].Big || l[0].IPs != bigHits || l[0].Hits != bigHits || l[0].Blocked != 0 || len(l[0].Top) != 20 {
		t.Fatalf("%+v", l)
	}
}

func TestOrdinaryErrorsAreNoAttack(t *testing.T) {
	x := newAttackEnv(t)
	for i := 0; i < 500; i++ {
		x.req(fmt.Sprintf("198.51.%d.%d", i/250, i%250), fmt.Sprintf("GET /old-%d", i), 404)
	}
	x.step(5 * time.Second)
	if l := x.list(); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
	// The allow list and other hosts do not count either.
	x.Allow(netip.MustParsePrefix("198.51.100.0/24"), "")
	for i := 0; i < bigHits; i++ {
		x.req("198.51.100.7", "GET /.env", 404)
		x.webLine(`"203.0.113.9|404|hpanel|GET /.env HTTP/1.1|Mozilla/5.0|-"`)
		x.webLine(`"203.0.113.9|404|site_gone|GET /.env HTTP/1.1|Mozilla/5.0|-"`)
	}
	x.step(5 * time.Second)
	if l := x.list(); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
}

func TestFlood(t *testing.T) {
	x := newAttackEnv(t)
	s := x.Settings()
	s.SiteFlood = MinSiteFlood
	if err := x.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	*x.now = x.now.Truncate(time.Minute)
	minute := func(n int) {
		for i := 0; i < n; i++ {
			x.req(fmt.Sprintf("198.18.%d.%d", i/250, i%250), "GET /", 200)
		}
		x.step(time.Minute)
	}
	// A busy site: 60 a minute is usual, 400 is a good day.
	for i := 0; i < 20; i++ {
		minute(60)
	}
	for i := 0; i < 5; i++ {
		minute(400)
	}
	if l := x.list(); len(l) != 0 {
		t.Fatalf("a good day is an attack: %+v", l)
	}
	for i := 0; i < 60; i++ {
		minute(0)
	}
	minute(500) // a single hot minute
	minute(0)
	if l := x.list(); len(l) != 0 {
		t.Fatalf("one hot minute: %+v", l)
	}
	minute(700)
	minute(700)
	x.told(1)
	if l := x.list(); len(l) != 1 || !l[0].Big || l[0].Peak != 700 || l[0].PeakIPs != 700 || l[0].Hits != 0 || l[0].IPs != 0 {
		t.Fatalf("%+v", l)
	}
	if !strings.Contains(x.owner[0], "700 cereri pe minut") || !strings.Contains(x.owner[0], "Cloudflare") {
		t.Fatal(x.owner[0])
	}
	x.step(quietBig)
	x.told(2)
}

// A flood that begins while the usual traffic is still being learned does not
// pass for it.
func TestFloodAfterRestart(t *testing.T) {
	x := newAttackEnv(t)
	s := x.Settings()
	s.SiteFlood = MinSiteFlood
	if err := x.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	*x.now = x.now.Truncate(time.Minute)
	minute := func(n int) {
		for i := 0; i < n; i++ {
			x.req(fmt.Sprintf("198.18.%d.%d", i/250, i%250), "GET /", 200)
		}
		x.step(time.Minute)
	}
	for i := 0; i < floodWarmUp-3; i++ {
		minute(2)
	}
	for i := 0; i < 6; i++ { // under the higher limit of the first minutes
		minute(450)
	}
	if l := x.list(); len(l) != 1 || !l[0].Big {
		t.Fatalf("%+v", l)
	}
}

// A scan of every site is one message for the administrator, not one each.
func TestAdminMessagesAreJoined(t *testing.T) {
	x := newAttackEnv(t)
	x.NotifySite = nil
	for _, d := range []string{"doi", "trei", "patru"} {
		if err := x.Store.CreateSite(&store.Site{Domain: d + ".ro", Slug: d + "_ro", Kind: "php"}); err != nil {
			t.Fatal(err)
		}
	}
	hitAll := func(slug string) {
		for i := 0; i < bigHits; i++ {
			x.webLine(fmt.Sprintf(`"198.51.100.%d|404|site_%s|GET /.env HTTP/1.1|Mozilla/5.0|-"`, i, slug))
		}
		x.step(5 * time.Second)
	}
	for _, s := range []string{"unu_ro", "doi_ro", "trei_ro", "patru_ro"} {
		hitAll(s)
	}
	if len(x.admin) != 1 {
		t.Fatalf("%q", x.admin)
	}
	x.step(newsEvery)
	if len(x.admin) != 2 || !strings.Contains(x.admin[1], "3 noutăți") || !strings.Contains(x.admin[1], "patru.ro") {
		t.Fatalf("%q", x.admin)
	}
}

func TestDeletedSite(t *testing.T) {
	x := newAttackEnv(t)
	for i := 0; i < bigHits; i++ {
		x.req(fmt.Sprintf("198.51.100.%d", i), "GET /.env", 404)
	}
	x.step(5 * time.Second)
	if err := x.Store.DeleteSite(x.site.ID); err != nil {
		t.Fatal(err)
	}
	x.step(quietBig)
	x.told(1)
	if l := x.list(); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
}
