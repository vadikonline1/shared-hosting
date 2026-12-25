// Package guard stops password guessing on the panel login and on SFTP.
//
// Failures are counted per client IP in the panel database, so a restart
// does not reset them:
//
//   - 3 failures within 10 minutes lock the IP out for 10 minutes;
//   - 10 failures within an hour block all its traffic in the firewall, on
//     the ladder of package shield (30 minutes, 4 hours, 24 hours, permanent;
//     Escalate). Without a managed firewall the login ban is permanent. An
//     admin lifts it in panel → Protecție, or with "hpanel unban <ip>".
//
// Exempt addresses (loopback and the IPs allowed in the firewall, i.e. the
// admins' own) are only ever locked for 10 minutes, never banned, so an
// admin cannot lock themselves out of the server.
package guard

import (
	"fmt"
	"log"
	"net/netip"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

const (
	ShortWindow = 10 * time.Minute
	ShortMax    = 3
	LockFor     = 10 * time.Minute
	LongWindow  = time.Hour
	LongMax     = 10
)

type Guard struct {
	Store *store.Store
	// Exempt reports addresses that may be locked but never banned.
	Exempt func(ip netip.Addr) bool
	// Escalate hands an address over the long limit to the attack
	// protection; it returns the end of the ban (zero = permanent) and
	// whether it was blocked. Nil: ban permanently here.
	Escalate func(ip, reason string) (until time.Time, blocked bool)
	// OnBan runs after a permanent ban (rewrite the firewall rules, notify).
	OnBan func(ip, reason string)
	Now   func() time.Time
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Blocked is returned while an IP is locked or banned.
type Blocked struct {
	Until time.Time // zero = permanent
}

func (b *Blocked) Error() string {
	if b.Until.IsZero() {
		return "acces blocat permanent pentru acest IP după prea multe încercări greșite; cere administratorului deblocarea"
	}
	m := int(time.Until(b.Until).Round(time.Minute).Minutes())
	if m < 1 {
		m = 1
	}
	return fmt.Sprintf("prea multe încercări greșite: încearcă din nou peste %d minute", m)
}

// Check returns a *Blocked error when ip may not try to log in now.
func (g *Guard) Check(ip string) error {
	b, err := g.Store.IPBanOf(ip)
	if err != nil {
		log.Printf("guard: %v", err)
		return nil
	}
	if b == nil {
		return nil
	}
	if b.Permanent() || b.Until.After(g.now()) {
		return &Blocked{Until: b.Until}
	}
	return nil
}

// Attempt is Check for a password that is about to be tried. Trying on
// while locked counts as a failure, so an attacker who does not stop reaches
// the firewall instead of waiting out one lock after another.
func (g *Guard) Attempt(ip, service string) error {
	err := g.Check(ip)
	if err == nil || g.Escalate == nil || err.(*Blocked).Until.IsZero() {
		return err
	}
	now := g.now()
	if g.Store.AddAuthFailure(ip, service, now) != nil {
		return err
	}
	if hour, _ := g.Store.CountAuthFailures(ip, now.Add(-LongWindow)); hour >= LongMax && !g.exempt(ip) {
		if until, blocked := g.escalate(ip, service, hour); blocked {
			return &Blocked{Until: until}
		}
	}
	return err
}

// escalate hands ip to the attack protection. The next step of its ladder
// needs new failures.
func (g *Guard) escalate(ip, service string, n int) (time.Time, bool) {
	until, blocked := g.Escalate(ip, fmt.Sprintf("%d încercări greșite într-o oră (%s)", n, service))
	if blocked {
		_ = g.Store.ClearAuthFailures(ip)
	}
	return until, blocked
}

// Fail records a failed login and locks or bans the IP when it crossed a
// limit. It returns the resulting block, if any.
func (g *Guard) Fail(ip, service string) error {
	now := g.now()
	if err := g.Store.AddAuthFailure(ip, service, now); err != nil {
		log.Printf("guard: %v", err)
		return nil
	}
	_ = g.Store.PruneAuthFailures(now.Add(-2 * LongWindow))
	hour, _ := g.Store.CountAuthFailures(ip, now.Add(-LongWindow))
	if hour >= LongMax && !g.exempt(ip) {
		if g.Escalate != nil {
			if until, blocked := g.escalate(ip, service, hour); blocked {
				return &Blocked{Until: until}
			}
			return g.lock(ip, service, now)
		}
		reason := fmt.Sprintf("%d încercări greșite într-o oră (%s)", hour, service)
		if err := g.Store.BanIP(ip, time.Time{}, reason); err != nil {
			log.Printf("guard: %v", err)
			return nil
		}
		log.Printf("guard: %s blocat permanent (%d eșecuri într-o oră, %s)", ip, hour, service)
		if g.OnBan != nil {
			g.OnBan(ip, reason)
		}
		return &Blocked{}
	}
	return g.lock(ip, service, now)
}

// lock refuses logins for a few minutes after too many failures.
func (g *Guard) lock(ip, service string, now time.Time) error {
	short, _ := g.Store.CountAuthFailures(ip, now.Add(-ShortWindow))
	if short >= ShortMax {
		until := now.Add(LockFor)
		if err := g.Store.BanIP(ip, until, fmt.Sprintf("%d încercări greșite în 10 minute (%s)", short, service)); err != nil {
			log.Printf("guard: %v", err)
			return nil
		}
		return &Blocked{Until: until}
	}
	return nil
}

// Success forgets the failures of ip after a correct login.
func (g *Guard) Success(ip string) { _ = g.Store.ClearAuthFailures(ip) }

func (g *Guard) exempt(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	return g.Exempt != nil && g.Exempt(a)
}
