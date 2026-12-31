package shield

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Engine is the panel half: it counts offences and decides the bans.
type Engine struct {
	Store *store.Store
	Paths Paths
	// WebLog is the web log all sites share (ols.ShieldLogFormat); EximLog
	// Exim's main log; Journal follows sshd and Dovecot. Empty/false = off.
	WebLog, EximLog string
	Journal         bool
	// Notify tells the administrator (e-mail, Telegram).
	Notify func(title, body string)
	// ApplyWeb renders OpenLiteSpeed's configuration again (visitors
	// behind Cloudflare are refused there).
	ApplyWeb func() error
	// Clouds lists the slugs of the file sharing sites (nil = none).
	Clouds func() map[string]bool
	// NotifySite tells the owners of a site about an attack on it; PanelURL
	// is the panel's address in messages.
	NotifySite func(siteID int64, subject, body string)
	PanelURL   string
	// Fetch reads a path of a site the way a visitor would, for the leak
	// check (fetchLocal when nil).
	Fetch func(ctx context.Context, domain, path string) (int, []byte, error)
	Now   func() time.Time
	// LookupAddr/LookupHost confirm search engines (net.DefaultResolver).
	LookupAddr func(ctx context.Context, ip string) ([]string, error)
	LookupHost func(ctx context.Context, host string) ([]string, error)
	HTTP       *http.Client

	mu       sync.Mutex
	settings Settings
	allow    []netip.Prefix
	ready    bool
	counts   map[countKey]*counter
	quiet    map[string]time.Time // throttles repeated journal lines
	seen     map[Caught]bool
	base     map[string]int64 // drops at the start of the last step
	bots     map[string]bool
	pending  []string // bans not yet announced
	npending int
	started  time.Time
	admins   map[string]time.Time
	leaks    chan Request
	web      string    // WebRules in use, to notice changes
	webAt    time.Time // zero: apply the next change at once
	refresh  chan bool
	robots   map[store.BotHit]store.BotCount // seen since the last minute

	cloudMu sync.Mutex
	clouds  map[string]bool // Clouds' last answer
	cloudAt time.Time

	watches map[string]*siteWatch // by slug
	news    []attackNews          // for the administrator, not sent yet
	newsAt  time.Time             // of the last message
}

type countKey struct {
	rule string
	ip   netip.Prefix
}

// counter counts offences in a sliding window: exact times for small
// limits, two half-weighted buckets for large ones, a set for distinct ones.
type counter struct {
	times     []int64
	distinct  map[uint64]int64
	start     int64
	cur, prev int
	last      int64
}

const (
	exactMax  = 64
	maxCounts = 100000
)

func (c *counter) add(now int64, r RuleSet, distinct string) bool {
	c.last = now
	w := int64(r.Window)
	switch {
	case distinct != "":
		if c.distinct == nil {
			c.distinct = map[uint64]int64{}
		}
		h := fnv.New64a()
		h.Write([]byte(distinct))
		c.distinct[h.Sum64()] = now
		if len(c.distinct) >= r.Max {
			for k, t := range c.distinct {
				if t <= now-w {
					delete(c.distinct, k)
				}
			}
		}
		return len(c.distinct) >= r.Max
	case r.Max <= exactMax:
		keep := c.times[:0]
		for _, t := range c.times {
			if t > now-w {
				keep = append(keep, t)
			}
		}
		c.times = append(keep, now)
		return len(c.times) >= r.Max
	}
	if d := now - c.start; d >= 2*w {
		c.start, c.cur, c.prev = now, 0, 0
	} else if d >= w {
		c.start, c.prev, c.cur = c.start+w, c.cur, 0
	}
	c.cur++
	frac := float64(now-c.start) / float64(w)
	return float64(c.cur)+float64(c.prev)*(1-frac) >= float64(r.Max)
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) lists() *listStore {
	c := e.HTTP
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	return &listStore{Dir: e.Paths.ListsDir, HTTP: c}
}

// init prepares the maps and reads the settings. mu must be held.
func (e *Engine) init() {
	if e.ready {
		return
	}
	e.ready = true
	e.counts, e.quiet, e.seen = map[countKey]*counter{}, map[string]time.Time{}, map[Caught]bool{}
	e.base, e.bots, e.admins = map[string]int64{}, map[string]bool{}, map[string]time.Time{}
	e.watches = map[string]*siteWatch{}
	e.leaks, e.refresh = make(chan Request, 8), make(chan bool, 1)
	e.started = e.now()
	if e.Paths.ListsDir != "" {
		_ = os.MkdirAll(e.Paths.ListsDir, 0o700)
	}
	e.reloadLocked()
	e.resumeAttacksLocked()
}

func (e *Engine) reloadLocked() {
	e.settings = LoadSettings(e.Store)
	allow, err := effectiveAllow(e.Store, e.lists(), e.now())
	if err != nil {
		log.Printf("shield: %v", err)
		return
	}
	e.allow = allow
}

// Sync reads the settings and the allow list again and passes the bans on
// to the kernel.
func (e *Engine) Sync() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	e.webAt = time.Time{} // an administrator changed something
	e.reloadLocked()
	return Sync(e.Store, e.Paths)
}

// Settings returns the current settings.
func (e *Engine) Settings() Settings { return LoadSettings(e.Store) }

// SaveSettings stores new settings and applies them.
func (e *Engine) SaveSettings(s Settings) error {
	if err := s.Save(e.Store); err != nil {
		return err
	}
	return e.Sync()
}

func (e *Engine) allowed(p netip.Prefix) bool {
	return slices.ContainsFunc(e.allow, func(a netip.Prefix) bool {
		// An IPv6 attacker is a /64: one allowed address inside it is
		// let through by the kernel, the rest can still be blocked.
		return a.Bits() <= p.Bits() && a.Contains(p.Addr())
	})
}

// Allowed reports whether an address is on the (effective) allow list.
func (e *Engine) Allowed(a netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	a = a.Unmap()
	return e.allowed(netip.PrefixFrom(a, a.BitLen()))
}

// Observe counts one offence and blocks the address over the limit.
func (e *Engine) Observe(ev Event) {
	ip := ev.IP.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	if e.settings.Mode == ModeOff {
		return
	}
	r, ok := e.settings.Rules[ev.Rule]
	if !ok || !r.On {
		return
	}
	now := e.now()
	k := countKey{ev.Rule, Key(ip)}
	c := e.counts[k]
	if c == nil {
		if len(e.counts) >= maxCounts {
			e.pruneLocked(now)
			if len(e.counts) >= maxCounts {
				return
			}
		}
		c = &counter{start: now.Unix()}
		e.counts[k] = c
	}
	if !c.add(now.Unix(), r, ev.Distinct) {
		return
	}
	delete(e.counts, k)
	if e.allowed(netip.PrefixFrom(ip, ip.BitLen())) {
		e.noteLocked(store.ShieldEvent{At: now, IP: ip.String(), Rule: ev.Rule, Action: "allowed", Detail: ev.Detail}, time.Hour)
		return
	}
	if strings.HasPrefix(ev.Rule, "web_") && ev.Rule != "web_attack" && searchBotRe.MatchString(ev.Agent) {
		if real, known := e.bots[ip.String()]; !known {
			// DNS may be slow: decide without holding anything up.
			go func() {
				real := e.isSearchBot(ip)
				e.mu.Lock()
				defer e.mu.Unlock()
				if len(e.bots) > 10000 {
					clear(e.bots)
				}
				e.bots[ip.String()] = real
				if !real {
					_, blocked := e.banLocked(Key(ip), ev)
					e.overLocked(ev, r.Max, blocked)
				}
			}()
			return
		} else if real {
			return
		}
	}
	_, blocked := e.banLocked(Key(ip), ev)
	e.overLocked(ev, r.Max, blocked)
}

var searchDomains = []string{".googlebot.com", ".google.com", ".search.msn.com", ".yandex.ru", ".yandex.net", ".yandex.com",
	".applebot.apple.com", ".duckduckgo.com", ".crawl.baidu.com", ".crawl.baidu.jp"}

// isSearchBot confirms a search engine as they document it: the reverse
// name is in their domain and leads back to the address.
func (e *Engine) isSearchBot(ip netip.Addr) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	la, lh := e.LookupAddr, e.LookupHost
	if la == nil {
		la = net.DefaultResolver.LookupAddr
	}
	if lh == nil {
		lh = net.DefaultResolver.LookupHost
	}
	names, _ := la(ctx, ip.String())
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if !slices.ContainsFunc(searchDomains, func(d string) bool { return strings.HasSuffix(n, d) }) {
			continue
		}
		addrs, _ := lh(ctx, n)
		for _, a := range addrs {
			if b, err := netip.ParseAddr(a); err == nil && b.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

// noteLocked writes a journal line, at most once per interval for the same
// address, rule and action.
func (e *Engine) noteLocked(ev store.ShieldEvent, every time.Duration) {
	if every > 0 {
		k := ev.IP + "|" + ev.Rule + "|" + ev.Action
		if t, ok := e.quiet[k]; ok && ev.At.Sub(t) < every {
			return
		}
		e.quiet[k] = ev.At
	}
	if err := e.Store.AddShieldEvent(ev); err != nil {
		log.Printf("shield: %v", err)
	}
}

// banLocked puts an address on the next step of the ladder.
func (e *Engine) banLocked(p netip.Prefix, ev Event) (until time.Time, blocked bool) {
	now := e.now()
	ip := keyString(p)
	cur, err := e.Store.IPBanOf(ip)
	if err != nil {
		log.Printf("shield: %v", err)
		return
	}
	if cur != nil && cur.Firewall && (cur.Permanent() || cur.Until.After(now)) {
		// Lines written before the ban took effect. A visitor who also
		// comes through Cloudflare must be refused there too.
		if ev.Proxied && !cur.Proxied {
			cur.Proxied = true
			_ = e.Store.SetFirewallBan(*cur)
		}
		return cur.Until, true
	}
	if e.settings.Mode != ModeBlock {
		e.noteLocked(store.ShieldEvent{At: now, IP: ip, Rule: ev.Rule, Action: "monitor", Detail: ev.Detail}, 30*time.Minute)
		return
	}
	level, err := e.Store.OffenderLevel(ip, now.AddDate(0, 0, -e.settings.Forget))
	if err != nil {
		log.Printf("shield: %v", err)
	}
	level++
	return e.setBanLocked(ip, level, ev), true
}

func (e *Engine) setBanLocked(ip string, level int, ev Event) time.Time {
	now := e.now()
	level = min(level, len(e.settings.Steps)+1)
	var until time.Time
	if d := e.settings.Step(level); d > 0 {
		until = now.Add(d)
	}
	reason := RuleName(ev.Rule)
	if ev.Detail != "" {
		reason += ": " + ev.Detail
	}
	b := store.IPBan{IP: ip, Until: until, Reason: reason, Created: now, Rule: ev.Rule, Level: level, Proxied: ev.Proxied}
	if err := e.Store.SetFirewallBan(b); err != nil {
		log.Printf("shield: %v", err)
		return until
	}
	_ = e.Store.SetOffenderLevel(ip, level, now)
	delete(e.base, ip)
	e.noteLocked(store.ShieldEvent{At: now, IP: ip, Rule: ev.Rule, Action: "ban", Until: until, Detail: ev.Detail}, 0)
	if err := Sync(e.Store, e.Paths); err != nil {
		log.Printf("shield: %v", err)
	}
	e.npending++
	if len(e.pending) < 15 {
		how := "permanent"
		if !until.IsZero() {
			how = "până la " + until.Format("02.01 15:04")
		}
		e.pending = append(e.pending, fmt.Sprintf("%s (%s): %s", ip, how, reason))
	}
	return until
}

// Report blocks an address some other part of the panel caught (too many
// wrong passwords). It returns the end of the ban (zero = permanent) and
// whether the address is blocked now.
func (e *Engine) Report(ip netip.Addr, rule, detail string) (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	ip = ip.Unmap()
	if e.settings.Mode != ModeBlock || e.allowed(netip.PrefixFrom(ip, ip.BitLen())) {
		return time.Time{}, false
	}
	// The panel may have been reached through Cloudflare; refusing an
	// address in OpenLiteSpeed too costs nothing.
	return e.banLocked(Key(ip), Event{Rule: rule, Detail: detail, Proxied: true})
}

// Block bans an address or a network by hand; d = 0 is permanent.
func (e *Engine) Block(p netip.Prefix, d time.Duration, note string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	e.webAt = time.Time{}
	e.reloadLocked()
	if p.IsSingleIP() {
		if e.allowed(p) {
			return fmt.Errorf("%s e pe lista albă: scoate-l întâi de acolo", keyString(p))
		}
		p = Key(p.Addr())
	} else if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
		return errors.New("rețeaua e prea mare: cel mult /8 (IPv4) sau /16 (IPv6)")
	} else if e.allowed(p) {
		return fmt.Errorf("%s e pe lista albă: scoate-o întâi de acolo", keyString(p))
	}
	now := e.now()
	b := store.IPBan{IP: keyString(p), Reason: "Manual", Created: now, Rule: "manual", Proxied: true}
	if note = clip(strings.TrimSpace(note)); note != "" {
		b.Reason += ": " + note
	}
	if d > 0 {
		b.Until = now.Add(d)
	}
	if err := e.Store.SetFirewallBan(b); err != nil {
		return err
	}
	e.noteLocked(store.ShieldEvent{At: now, IP: b.IP, Rule: "manual", Action: "ban", Until: b.Until, Detail: note}, 0)
	return Sync(e.Store, e.Paths)
}

// Unblock removes a ban; the address starts again from the first step.
func (e *Engine) Unblock(ip string) error {
	p, err := ParsePrefix(ip)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	e.webAt = time.Time{}
	keys := []string{keyString(p)}
	if p.IsSingleIP() && p.Addr().Is6() {
		keys = append(keys, keyString(Key(p.Addr())))
	}
	for _, k := range keys {
		if err := e.Store.UnbanIP(k); err != nil {
			return err
		}
	}
	for k := range e.counts {
		if p.Overlaps(k.ip) {
			delete(e.counts, k)
		}
	}
	e.noteLocked(store.ShieldEvent{At: e.now(), IP: keys[len(keys)-1], Rule: "manual", Action: "unban"}, 0)
	return Sync(e.Store, e.Paths)
}

// UnblockAll removes every ban.
func (e *Engine) UnblockAll() (int64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	e.webAt = time.Time{}
	n, err := e.Store.UnbanAll()
	if err != nil {
		return 0, err
	}
	clear(e.counts)
	clear(e.base)
	e.noteLocked(store.ShieldEvent{At: e.now(), IP: "toate", Rule: "manual", Action: "unban", Detail: fmt.Sprintf("%d blocări șterse", n)}, 0)
	return n, Sync(e.Store, e.Paths)
}

// Allow puts an address or network on the allow list and lifts the bans it
// covers.
func (e *Engine) Allow(p netip.Prefix, note string) error {
	if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
		return errors.New("rețeaua e prea mare pentru lista albă")
	}
	if err := e.Store.SaveAllow(store.Allow{CIDR: keyString(p), Note: clip(strings.TrimSpace(note))}); err != nil {
		return err
	}
	bans, err := e.Store.IPBans(e.now())
	if err != nil {
		return err
	}
	for _, b := range bans {
		q, err := ParsePrefix(b.IP)
		if err != nil {
			continue
		}
		if p.Bits() <= q.Bits() && p.Contains(q.Addr()) || q.Addr().Is6() && q.Bits() == 64 && q.Contains(p.Addr()) {
			if err := e.Store.UnbanIP(b.IP); err != nil {
				return err
			}
		}
	}
	return e.Sync()
}

// Disallow removes an entry of the allow list.
func (e *Engine) Disallow(cidr string) error {
	if err := e.Store.DeleteAllow(cidr); err != nil {
		return err
	}
	return e.Sync()
}

// adminFor is how long an administrator's address stays allowed after
// their last visit.
const adminFor = 7 * 24 * time.Hour

// SeenAdmin keeps the address of a logged-in administrator on the allow
// list, so they can never lock themselves out.
func (e *Engine) SeenAdmin(user, ip string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	a = a.Unmap()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	now := e.now()
	if a.IsLoopback() || now.Sub(e.admins[a.String()]) < time.Hour {
		return
	}
	e.admins[a.String()] = now
	if err := e.Store.SaveAllow(store.Allow{CIDR: a.String(), Auto: true, Note: "administrator conectat: " + user, Expires: now.Add(adminFor)}); err != nil {
		log.Printf("shield: %v", err)
		return
	}
	e.reloadLocked()
	if err := Sync(e.Store, e.Paths); err != nil {
		log.Printf("shield: %v", err)
	}
}

// RefreshLists asks for a new download of all lists now.
func (e *Engine) RefreshLists() {
	e.mu.Lock()
	e.init()
	c := e.refresh
	e.mu.Unlock()
	select {
	case c <- true:
	default:
	}
}

// ListStatuses returns the state of the downloaded lists by key.
func (e *Engine) ListStatuses() map[string]ListStatus { return e.lists().status() }

// CustomKey is the status key of a custom list.
func CustomKey(u string) string { return customKey(u) }

// ingest turns what the kernel caught into bans, and bans permanently the
// addresses that keep trying during the last temporary step.
func (e *Engine) ingest() {
	s := ReadState(e.Paths.State)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	for _, c := range s.Caught {
		// Reports from before a restart were handled then.
		if e.seen[c] || c.At < e.started.Add(-time.Minute).Unix() {
			continue
		}
		if len(e.seen) > 100000 {
			clear(e.seen)
		}
		e.seen[c] = true
		p, err := ParsePrefix(c.IP)
		r, ok := e.settings.Rules[c.Rule]
		if err != nil || !ok || !r.On || e.allowed(p) {
			continue
		}
		detail := "conexiuni la porturi închise"
		if c.Rule == "conn_flood" {
			detail = fmt.Sprintf("peste %d conexiuni noi pe secundă", r.Max)
		}
		e.banLocked(p, Event{Rule: c.Rule, Detail: detail})
	}
	if e.settings.Retry == 0 || e.settings.Mode != ModeBlock {
		return
	}
	now := e.now()
	last := len(e.settings.Steps)
	for ip, n := range s.Hits {
		b, err := e.Store.IPBanOf(ip)
		// The first minutes only show connections that were still open.
		if err != nil || b == nil || !b.Firewall || b.Permanent() || b.Level != last || now.Sub(b.Created) < 10*time.Minute || s.At.Before(b.Created) {
			continue
		}
		start, ok := e.base[ip]
		if !ok || n < start {
			e.base[ip] = n
			continue
		}
		if n-start >= int64(e.settings.Retry) {
			e.setBanLocked(ip, last+1, Event{Rule: "retry", Detail: fmt.Sprintf("%d încercări în timpul blocării de %s", n-start, Span(e.settings.Step(last))), Proxied: b.Proxied})
		}
	}
}

// Span writes a duration in words.
func Span(d time.Duration) string {
	m := int(d.Minutes())
	switch {
	case m >= 1440 && m%1440 == 0:
		if m == 1440 {
			return "24 de ore"
		}
		return fmt.Sprintf("%d zile", m/1440)
	case m >= 60 && m%60 == 0:
		if m == 60 {
			return "o oră"
		}
		return fmt.Sprintf("%d ore", m/60)
	}
	return fmt.Sprintf("%d min", m)
}

func (e *Engine) pruneLocked(now time.Time) {
	for k, c := range e.counts {
		if now.Unix()-c.last > int64(2*e.settings.Rules[k.rule].Window) {
			delete(e.counts, k)
		}
	}
	for k, t := range e.quiet {
		if now.Sub(t) > time.Hour {
			delete(e.quiet, k)
		}
	}
}

// syncWeb renders OpenLiteSpeed again when its part changed. Each reload
// has a cost, so it happens at most every 30 seconds.
func (e *Engine) syncWeb() {
	if e.ApplyWeb == nil {
		return
	}
	w := fmt.Sprintf("%+v", Web(e.Store, e.Paths))
	now := time.Now()
	e.mu.Lock()
	changed := w != e.web && now.Sub(e.webAt) >= 30*time.Second
	if changed {
		e.web, e.webAt = w, now
	}
	e.mu.Unlock()
	if changed {
		if err := e.ApplyWeb(); err != nil {
			log.Printf("shield: OpenLiteSpeed: %v", err)
		}
	}
}

// announce sends the bans of the last interval as one message.
func (e *Engine) announce() {
	e.mu.Lock()
	n, lines := e.npending, e.pending
	e.npending, e.pending = 0, nil
	on := e.settings.Notify
	e.mu.Unlock()
	if n == 0 || !on || e.Notify == nil {
		return
	}
	body := strings.Join(lines, "\n")
	if n > len(lines) {
		body += fmt.Sprintf("\n… și încă %d", n-len(lines))
	}
	title := fmt.Sprintf("🛡️ %d IP-uri blocate", n)
	if n == 1 {
		title = "🛡️ Un IP blocat"
	}
	e.Notify(title, body+"\n\nDetalii și deblocare: panel → Protecție")
}

// Run follows the logs and does the periodic work until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	if err := e.Sync(); err != nil {
		log.Printf("shield: %v", err)
	}
	e.mu.Lock()
	e.web = fmt.Sprintf("%+v", Web(e.Store, e.Paths)) // rendered at start-up
	e.mu.Unlock()
	if e.WebLog != "" {
		go Tail(ctx, e.WebLog, e.webLine)
	}
	if e.EximLog != "" {
		go Tail(ctx, e.EximLog, func(l string) {
			if ev, ok := ParseExim(l); ok {
				e.Observe(ev)
			}
		})
	}
	if e.Journal {
		go followJournal(ctx, func(l []byte) {
			if ev, ok := ParseJournal(l); ok {
				e.Observe(ev)
			}
		})
	}
	go e.leakLoop(ctx)
	go e.listLoop(ctx)

	fast, slow, digest := time.NewTicker(5*time.Second), time.NewTicker(time.Minute), time.NewTicker(15*time.Minute)
	defer fast.Stop()
	defer slow.Stop()
	defer digest.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
			safely(e.ingest)
			safely(e.syncWeb)
			safely(e.attackTick)
		case <-slow.C:
			safely(e.saveBots)
			safely(func() {
				now := e.now()
				e.mu.Lock()
				e.pruneLocked(now)
				forget := e.settings.Forget
				e.mu.Unlock()
				_ = e.Store.PruneShield(now.AddDate(0, 0, -90), now.AddDate(0, 0, -forget))
				_ = e.Store.PruneAttacks(now.AddDate(0, 0, -90))
				if err := e.Sync(); err != nil { // expired bans and entries
					log.Printf("shield: %v", err)
				}
			})
		case <-digest.C:
			safely(e.announce)
		}
	}
}

// safely keeps a bug in the protection from taking the panel down.
func safely(f func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("shield: %v\n%s", r, debug.Stack())
		}
	}()
	f()
}

func (e *Engine) listLoop(ctx context.Context) {
	t := time.NewTimer(20 * time.Second)
	defer t.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case force = <-e.refresh:
		case <-t.C:
		}
		if s := e.Settings(); s.Mode != ModeOff {
			safely(func() { e.lists().refresh(ctx, s, time.Now(), force) })
			if err := e.Sync(); err != nil {
				log.Printf("shield: %v", err)
			}
		}
		t.Reset(10 * time.Minute)
	}
}

func (e *Engine) webLine(l string) {
	r, ok := ParseWeb(l)
	if !ok || r.IP.IsLoopback() {
		return
	}
	evs := r.Events()
	if e.isCloud(r.Site()) {
		if r.cloudUser() {
			return
		}
		evs = r.cloudEvents(evs)
	}
	for _, ev := range evs {
		e.Observe(ev)
	}
	e.watch(r, evs)
	e.countBot(r)
	if r.Status == 200 && r.Method == "GET" && r.Site() != "" && leakPathRe.MatchString(r.Path) {
		select {
		case e.leaks <- r:
		default:
		}
	}
}

// Offender is an address with its number of bans, for the page.
type Offender struct {
	IP string
	N  int
}

// Top returns the most blocked addresses among events.
func Top(events []store.ShieldEvent, n int) []Offender {
	m := map[string]int{}
	for _, ev := range events {
		if ev.Action == "ban" || ev.Action == "monitor" {
			m[ev.IP]++
		}
	}
	var out []Offender
	for ip, c := range m {
		out = append(out, Offender{ip, c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].IP < out[j].IP })
	return out[:min(n, len(out))]
}
