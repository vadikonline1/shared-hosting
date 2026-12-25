package guard

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestGuard(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	bans := 0
	g := &Guard{Store: st, Now: func() time.Time { return now },
		Exempt: func(ip netip.Addr) bool { return ip.String() == "198.51.100.9" },
		OnBan:  func(string, string) { bans++ }}

	ip := "203.0.113.5"
	if g.Fail(ip, "panel") != nil || g.Fail(ip, "panel") != nil {
		t.Fatal("locked before 3 failures")
	}
	b := g.Fail(ip, "panel")
	if blk, ok := b.(*Blocked); !ok || blk.Until.IsZero() {
		t.Fatalf("3rd failure: %v", b)
	}
	if g.Check(ip) == nil {
		t.Fatal("not locked after 3 failures")
	}
	now = now.Add(11 * time.Minute)
	if g.Check(ip) != nil {
		t.Fatal("still locked after 10 minutes")
	}
	// Up to 10 within the hour: permanent.
	for i := 0; i < 7; i++ {
		now = now.Add(time.Minute)
		b = g.Fail(ip, "sftp")
	}
	if blk, ok := b.(*Blocked); !ok || !blk.Until.IsZero() {
		t.Fatalf("10th failure in an hour: %v", b)
	}
	if bans != 1 {
		t.Fatalf("OnBan called %d times", bans)
	}
	now = now.Add(48 * time.Hour)
	if g.Check(ip) == nil {
		t.Fatal("permanent ban expired")
	}
	list, _ := st.IPBans(now)
	if len(list) != 1 || !list[0].Permanent() {
		t.Fatalf("bans: %+v", list)
	}
	// A temporary lock never shortens a permanent ban.
	if err := st.BanIP(ip, now.Add(time.Minute), "x"); err != nil {
		t.Fatal(err)
	}
	if b, _ := st.IPBanOf(ip); !b.Permanent() {
		t.Fatal("permanent ban downgraded")
	}
	if err := st.UnbanIP(ip); err != nil || g.Check(ip) != nil {
		t.Fatal("unban failed")
	}

	// Exempt and loopback: locked, never banned.
	for _, ip := range []string{"198.51.100.9", "127.0.0.1"} {
		for i := 0; i < 12; i++ {
			now = now.Add(time.Minute)
			g.Fail(ip, "panel")
		}
		if b, _ := st.IPBanOf(ip); b == nil || b.Permanent() {
			t.Fatalf("%s: %+v", ip, b)
		}
	}
	// Success clears the count.
	g.Fail("192.0.2.1", "panel")
	g.Fail("192.0.2.1", "panel")
	g.Success("192.0.2.1")
	if g.Fail("192.0.2.1", "panel") != nil {
		t.Fatal("success did not reset failures")
	}
}

func TestEscalate(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	until, blocks, calls := now.Add(30*time.Minute), true, 0
	g := &Guard{Store: st, Now: func() time.Time { return now },
		Escalate: func(ip, reason string) (time.Time, bool) { calls++; return until, blocks },
		OnBan:    func(string, string) { t.Error("OnBan called: the shield announces its own bans") }}
	fail := func(ip string, n int) (last error) {
		for i := 0; i < n; i++ {
			last = g.Fail(ip, "panel")
		}
		return last
	}
	b, ok := fail("203.0.113.5", LongMax).(*Blocked)
	if !ok || !b.Until.Equal(until) || calls != 1 {
		t.Fatalf("%+v, %d calls", b, calls)
	}
	if n, _ := st.CountAuthFailures("203.0.113.5", now.Add(-time.Hour)); n != 0 {
		t.Fatalf("%d failures left: the next one would climb a step", n)
	}
	// Not blocked (allow list, monitor mode): the short lock still holds.
	blocks = false
	b, ok = fail("203.0.113.6", LongMax).(*Blocked)
	if !ok || b.Until.IsZero() || b.Until.After(now.Add(LockFor)) {
		t.Fatalf("%+v", b)
	}
	// Trying on while locked counts too: 3 failures lock, 7 more block.
	blocks, calls = true, 0
	fail("203.0.113.7", ShortMax)
	for i := ShortMax; i < LongMax-1; i++ {
		g.Attempt("203.0.113.7", "panel")
	}
	if calls != 0 {
		t.Fatal("blocked too early")
	}
	if b, ok = g.Attempt("203.0.113.7", "panel").(*Blocked); !ok || calls != 1 || !b.Until.Equal(until) {
		t.Fatalf("%+v, %d calls", b, calls)
	}
	if g.Attempt("203.0.113.8", "panel") != nil {
		t.Fatal("an address without failures is refused")
	}
}
