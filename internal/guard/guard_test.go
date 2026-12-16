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
