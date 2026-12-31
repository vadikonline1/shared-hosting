package shield

import (
	"net/netip"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/waf"
)

func TestWAFHit(t *testing.T) {
	e, _ := newEngine(t)
	hit := func(ip string, n int) {
		for range n {
			e.WAFHit(waf.Hit{IP: netip.MustParseAddr(ip), Site: "a_ro", Method: "POST", URI: "/contact", Path: "/contact", Kind: "sqli", Blocked: true})
		}
	}
	banned := func(ip string) bool { b, _ := e.Store.IPBanOf(ip); return b != nil }
	hit("203.0.113.5", 7)
	if banned("203.0.113.5") {
		t.Fatal("blocked under the limit")
	}
	hit("203.0.113.5", 1)
	if !banned("203.0.113.5") {
		t.Fatal("not blocked")
	}
	hit("127.0.0.1", 50)
	if banned("127.0.0.1") {
		t.Fatal("the server itself")
	}
}
