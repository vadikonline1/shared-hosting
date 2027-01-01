package shield

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// An attack on a site begins when an address breaks a rule there. One or two
// of those are the background noise of the Internet: they are blocked and
// listed, but nobody is woken up for them. It is big when many addresses
// take part, when hostile requests pile up (also from addresses that each
// stay under the limits), or when the site gets far more traffic than usual.

// Who hears about an attack at once.
const (
	AlertBig = "big" // only big ones
	AlertAll = "all" // also a single blocked address
	AlertOff = "off"
)

const (
	MinSiteFlood, MaxSiteFlood = 100, 1000000

	// FloodKind marks a flood from everybody together among an attack's kinds.
	FloodKind = "site_flood"

	bigIPs    = 5   // addresses over a limit within bigWindow
	bigHits   = 100 // hostile requests within bigWindow
	bigWindow = 10 * time.Minute

	// Quiet time after which an attack is over. A big one gets longer, so
	// that waves do not send a pair of messages each.
	quietSmall, quietBig = 15 * time.Minute, 30 * time.Minute

	floodTimes  = 10 // times the usual traffic
	floodWarmUp = 10 // minutes needed to know what is usual

	maxAttackIPs = 10000
	newsEvery    = time.Minute // between messages to the administrator
	saveEvery    = 30 * time.Second
)

// hostileRules are those whose every request counts, before any limit. The
// others (404s, ordinary requests) only count once an address is over it.
var hostileRules = []string{"web_attack", "web_probe", "web_tool", "web_waf", "web_login", "web_xmlrpc"}

type hit struct {
	at           time.Time
	ip           string
	rule, detail string
}

// siteWatch is what the engine remembers about a site.
type siteWatch struct {
	recent []hit                // the last bigHits hostile requests
	over   map[string]time.Time // addresses over a limit
	attack *liveAttack
	lookup time.Time // no such site: do not ask again before

	// Traffic: the current minute, the one before and the usual.
	minute    int64
	req, prev int
	ips       map[netip.Addr]struct{}
	usual     float64
	learned   int // minutes
}

type liveAttack struct {
	store.SiteAttack
	site    store.Site
	ips     map[string]*store.AttackIP
	lastBig time.Time
	saved   time.Time
	dirty   bool
}

// attackNews is a message about an attack.
type attackNews struct{ subject, body string }

func (e *Engine) watchLocked(slug string) *siteWatch {
	w := e.watches[slug]
	if w == nil {
		// Quiet since the start is traffic too: without it the first ten
		// minutes of a flood on a quiet site would count as learning.
		w = &siteWatch{over: map[string]time.Time{}, ips: map[netip.Addr]struct{}{}, minute: e.started.Unix() / 60}
		e.watches[slug] = w
	}
	return w
}

// roll closes the minutes that have passed.
func (w *siteWatch) roll(minute int64, set int) {
	gap := minute - w.minute
	if gap == 0 {
		return
	}
	if w.minute != 0 && gap > 0 {
		w.learn(w.req, set)
		for i := int64(1); i < min(gap, 600); i++ {
			w.learn(0, set)
		}
	}
	w.prev = 0
	if gap == 1 {
		w.prev = w.req
	}
	w.minute, w.req = minute, 0
	clear(w.ips)
}

// learn adds a minute to the usual traffic: an average over about half an
// hour, which a flood moves only slowly. In the first minutes nothing says
// what is a flood, so none counts for more than the limit: otherwise one that
// begins right after a restart would pass for the usual traffic.
func (w *siteWatch) learn(n, set int) {
	w.learned++
	if w.learned <= floodWarmUp {
		n = min(n, set)
	}
	d := float64(min(w.learned, 30))
	if w.learned > floodWarmUp && float64(n) > floodTimes*w.usual {
		d = 240
	}
	w.usual += (float64(n) - w.usual) / d
}

// floodLimit is the number of requests per minute that is too much.
func (w *siteWatch) floodLimit(set int) int {
	if w.learned < floodWarmUp {
		return 5 * set
	}
	return max(set, int(floodTimes*w.usual))
}

func (w *siteWatch) big(now time.Time) bool {
	if len(w.recent) >= bigHits && now.Sub(w.recent[0].at) < bigWindow {
		return true
	}
	n := 0
	for _, t := range w.over {
		if now.Sub(t) < bigWindow {
			n++
		}
	}
	return n >= bigIPs
}

// watch follows the traffic and the hostile requests of a site.
func (e *Engine) watch(r Request, evs []Event) {
	slug := r.Site()
	if slug == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	if e.settings.Mode == ModeOff {
		return
	}
	now := e.now()
	w := e.watchLocked(slug)
	w.roll(now.Unix()/60, e.settings.SiteFlood)
	w.req++
	if len(w.ips) < maxAttackIPs {
		w.ips[r.IP] = struct{}{}
	}
	if lim := w.floodLimit(e.settings.SiteFlood); w.req >= lim && (w.prev >= lim || w.req >= 5*lim) {
		if a := e.attackLocked(slug, w, now); a != nil {
			a.Kinds[FloodKind] = 1
			if w.req > a.Peak {
				a.Peak, a.PeakIPs = w.req, len(w.ips)
			}
			a.markBig(now)
		}
	}
	i := slices.IndexFunc(evs, func(ev Event) bool {
		return slices.Contains(hostileRules, ev.Rule) && e.settings.Rules[ev.Rule].On
	})
	if i < 0 || e.allowed(netip.PrefixFrom(r.IP, r.IP.BitLen())) {
		return
	}
	e.hostileLocked(slug, w, evs[i], now)
}

// hostileLocked adds a hostile request to what is known about a site.
func (e *Engine) hostileLocked(slug string, w *siteWatch, ev Event, now time.Time) {
	h := hit{at: now, ip: keyString(Key(ev.IP.Unmap())), rule: ev.Rule, detail: ev.Detail}
	if len(w.recent) >= bigHits {
		w.recent = append(w.recent[:0], w.recent[1:]...)
	}
	if w.attack != nil {
		w.attack.add(h, 1)
	}
	w.recent = append(w.recent, h)
	if w.big(now) {
		if a := e.attackLocked(slug, w, now); a != nil {
			a.markBig(now)
		}
	}
}

// overLocked records that an address went over a rule's limit on a site.
func (e *Engine) overLocked(ev Event, limit int, blocked bool) {
	if ev.Site == "" || ev.Rule == "web_ai" {
		return
	}
	now := e.now()
	w := e.watchLocked(ev.Site)
	h := hit{at: now, ip: keyString(Key(ev.IP.Unmap())), rule: ev.Rule, detail: ev.Detail}
	if len(w.over) < maxAttackIPs {
		w.over[h.ip] = now
	}
	a := e.attackLocked(ev.Site, w, now)
	if a == nil {
		return
	}
	n := 0 // watch counts these one by one
	if !slices.Contains(hostileRules, ev.Rule) {
		n = limit
	}
	a.add(h, n)
	if ip := a.ips[h.ip]; ip != nil && blocked && !ip.Blocked {
		ip.Blocked = true
		a.Blocked++
	}
	if w.big(now) {
		a.markBig(now)
	}
}

// attackLocked returns the attack going on, or begins one with the hostile
// requests that led to it.
func (e *Engine) attackLocked(slug string, w *siteWatch, now time.Time) *liveAttack {
	if w.attack != nil {
		return w.attack
	}
	if now.Before(w.lookup) {
		return nil
	}
	site, err := e.Store.SiteBySlug(slug)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			log.Printf("shield: %v", err)
		}
		w.lookup = now.Add(time.Minute)
		return nil
	}
	a := newLive(store.SiteAttack{SiteID: site.ID, Started: now, Last: now}, *site)
	for _, h := range w.recent {
		if now.Sub(h.at) < bigWindow {
			if h.at.Before(a.Started) {
				a.Started = h.at
			}
			a.add(h, 1)
		}
	}
	a.Last, a.dirty = now, true
	w.attack = a
	return a
}

func newLive(s store.SiteAttack, site store.Site) *liveAttack {
	a := &liveAttack{SiteAttack: s, site: site, ips: map[string]*store.AttackIP{}}
	if a.Kinds == nil {
		a.Kinds = map[string]int{}
	}
	for _, ip := range s.Top {
		a.ips[ip.IP] = &ip
	}
	return a
}

func (a *liveAttack) add(h hit, n int) {
	a.Last, a.dirty = h.at, true
	a.Hits += n
	a.Kinds[h.rule] += n
	ip := a.ips[h.ip]
	if ip == nil && len(a.ips) < maxAttackIPs {
		ip = &store.AttackIP{IP: h.ip}
		a.ips[h.ip] = ip
		a.IPs++
	}
	if ip != nil {
		ip.Hits += n
	}
	_, d, _ := strings.Cut(h.detail, ": ") // the site is known
	if d != "" && len(a.Samples) < 10 && !slices.Contains(a.Samples, d) {
		a.Samples = append(a.Samples, d)
	}
}

func (a *liveAttack) markBig(now time.Time) {
	a.Big, a.Last, a.lastBig, a.dirty = true, now, now, true
}

// over reports whether the attack has stopped, and when.
func (a *liveAttack) over(now time.Time) (time.Time, bool) {
	if a.Big {
		return a.lastBig, now.Sub(a.lastBig) >= quietBig
	}
	return a.Last, now.Sub(a.Last) >= quietSmall
}

func (a *liveAttack) top() []store.AttackIP {
	var out []store.AttackIP
	for _, ip := range a.ips {
		out = append(out, *ip)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Hits > out[j].Hits || out[i].Hits == out[j].Hits && out[i].IP < out[j].IP
	})
	return out[:min(20, len(out))]
}

// resumeAttacksLocked goes on with the attacks from before a restart.
func (e *Engine) resumeAttacksLocked() {
	list, err := e.Store.ActiveAttacks()
	if err != nil {
		log.Printf("shield: %v", err)
	}
	for _, s := range list {
		site, err := e.Store.Site(s.SiteID)
		if err != nil {
			continue
		}
		a := newLive(s, *site)
		a.lastBig = s.Last
		e.watchLocked(site.Slug).attack = a
	}
}

// attackTick saves the attacks, ends those that stopped and tells people.
func (e *Engine) attackTick() {
	if send := e.attackStep(); len(send) > 0 {
		go safely(func() {
			for _, f := range send {
				f()
			}
		})
	}
}

func (e *Engine) attackStep() (send []func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	now := e.now()
	for _, w := range e.watches {
		w.roll(now.Unix()/60, e.settings.SiteFlood)
		for ip, t := range w.over {
			if now.Sub(t) >= bigWindow {
				delete(w.over, ip)
			}
		}
		a := w.attack
		if a == nil {
			continue
		}
		var news []attackNews
		end, over := a.over(now)
		want := 0
		switch {
		case a.Big && e.settings.SiteAlert != AlertOff:
			want = 2
		case e.settings.SiteAlert == AlertAll:
			want = 1
		}
		if want > a.Notified && !over {
			news = append(news, a.startNews(e.settings.Mode))
			a.Notified = want
		}
		if over {
			a.Ended = end
			if a.Notified > 0 && want > 0 {
				news = append(news, a.endNews())
			}
			w.attack = nil
		}
		if over || len(news) > 0 || a.dirty && now.Sub(a.saved) >= saveEvery {
			a.Top, a.saved, a.dirty = a.top(), now, false
			if err := e.Store.SaveAttack(&a.SiteAttack); err != nil {
				w.attack = nil // the site was deleted
				if !errors.Is(err, store.ErrNotFound) {
					log.Printf("shield: %v", err)
				}
				continue
			}
		}
		for _, n := range news {
			e.news = append(e.news, n)
			if id := a.SiteID; e.NotifySite != nil {
				send = append(send, func() { e.NotifySite(id, n.subject, n.body) })
			}
		}
	}
	// Someone who goes through all the sites must not send a message for each.
	if len(e.news) > 0 && now.Sub(e.newsAt) >= newsEvery {
		n := joinNews(e.news)
		e.news, e.newsAt = nil, now
		if e.Notify != nil {
			send = append(send, func() { e.Notify(n.subject, n.body+"\n\n"+e.PanelURL+"/attacks") })
		}
	}
	return send
}

func joinNews(l []attackNews) attackNews {
	if len(l) == 1 {
		return l[0]
	}
	var b strings.Builder
	for i, n := range l {
		if i == 10 {
			fmt.Fprintf(&b, "… și încă %d", len(l)-i)
			break
		}
		b.WriteString(n.subject + "\n" + n.body + "\n\n")
	}
	return attackNews{fmt.Sprintf("🚨 Atacuri asupra site-urilor: %d noutăți", len(l)), strings.TrimSpace(b.String())}
}

// AttackKind is one kind of offence in an attack, in words.
type AttackKind struct{ Name, Count string }

// AttackKinds lists what an attack consisted of, most frequent first.
func AttackKinds(a store.SiteAttack) []AttackKind {
	var keys []string
	for k := range a.Kinds {
		if k != FloodKind {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		return a.Kinds[keys[i]] > a.Kinds[keys[j]] || a.Kinds[keys[i]] == a.Kinds[keys[j]] && keys[i] < keys[j]
	})
	var out []AttackKind
	if a.Kinds[FloodKind] > 0 {
		out = append(out, AttackKind{RuleName(FloodKind), fmt.Sprintf("până la %d cereri pe minut, vizitatori diferiți: %d", a.Peak, a.PeakIPs)})
	}
	for _, k := range keys {
		out = append(out, AttackKind{RuleName(k), fmt.Sprintf("cereri: %d", a.Kinds[k])})
	}
	return out
}

// AttackAdvice says what a flood needs, which the server cannot stop alone.
func AttackAdvice(a store.SiteAttack, proxied bool) string {
	switch {
	case a.Kinds[FloodKind] == 0:
		return ""
	case proxied:
		return "Dacă nu e o creștere reală de vizitatori, pornește „Under Attack Mode” în contul Cloudflare al domeniului până trece."
	}
	return "Dacă nu e o creștere reală de vizitatori, trece domeniul prin proxy-ul Cloudflare: un val din multe adrese nu poate fi oprit complet pe server."
}

// The messages hold no text chosen by the attacker (addresses of pages,
// names of tools): those are only in the panel.

func (a *liveAttack) startNews(mode string) attackNews {
	var b strings.Builder
	fmt.Fprintf(&b, "A început la %s.\n\n", a.Started.Format("02.01 15:04"))
	for _, k := range AttackKinds(a.SiteAttack) {
		b.WriteString("• " + k.Name + ": " + k.Count + "\n")
	}
	if a.IPs > 0 {
		fmt.Fprintf(&b, "\nAdrese atacatoare: %d, blocate: %d\n", a.IPs, a.Blocked)
		for _, ip := range a.top()[:min(5, len(a.ips))] {
			b.WriteString("• " + ip.IP + "\n")
		}
	}
	if mode == ModeBlock {
		b.WriteString("\nAdresele care trec de limite sunt blocate automat.")
	} else {
		b.WriteString("\nProtecția doar înregistrează: nimeni nu e blocat.")
	}
	if s := AttackAdvice(a.SiteAttack, a.site.CFProxied); s != "" {
		b.WriteString("\n" + s)
	}
	b.WriteString("\nPrimești încă un mesaj când se oprește.")
	subject := "🚨 Atac asupra " + a.site.Domain
	if a.Notified > 0 {
		subject = "🚨 Atacul asupra " + a.site.Domain + " s-a intensificat"
	}
	return attackNews{subject, b.String()}
}

func (a *liveAttack) endNews() attackNews {
	body := fmt.Sprintf("De la %s până la %s.\n\nCereri ostile: %d\nAdrese atacatoare: %d, blocate: %d",
		a.Started.Format("02.01 15:04"), a.Ended.Format("02.01 15:04"), a.Hits, a.IPs, a.Blocked)
	if a.Peak > 0 {
		body += fmt.Sprintf("\nVârf de trafic: %d cereri pe minut", a.Peak)
	}
	return attackNews{"✅ Atacul asupra " + a.site.Domain + " s-a oprit", body}
}
