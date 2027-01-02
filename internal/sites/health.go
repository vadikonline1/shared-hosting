package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/health"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
)

// SettingHealthEvery is the number of minutes between two checks of a domain
// ("" = the default, "0" = no automatic checks).
const SettingHealthEvery = "health_every"

// HealthIntervals are the choices, in minutes.
var HealthIntervals = []int{1, 5, 15, 30}

const (
	healthDefault = 5
	// A domain is reported down after this many failed checks in a row, one
	// minute apart: a reload of the web server must not wake anyone.
	healthFails    = 2
	healthParallel = 5
	// New sites are not checked automatically before they can be set up.
	healthGrace = 10 * time.Minute
)

// StateSetup is a domain whose DNS never led here: shown, never reported.
const StateSetup = "setup"

// HealthMinutes returns the interval (0 = off).
func (m *Manager) HealthMinutes() int {
	n, err := strconv.Atoi(m.Store.Setting(SettingHealthEvery))
	if err != nil || n != 0 && !slices.Contains(HealthIntervals, n) {
		return healthDefault
	}
	return n
}

// SetHealthMinutes saves the interval.
func (m *Manager) SetHealthMinutes(n int) error {
	if n != 0 && !slices.Contains(HealthIntervals, n) {
		return errors.New("interval invalid")
	}
	return m.Store.SetSetting(SettingHealthEvery, strconv.Itoa(n))
}

// HealthHost is a hosted domain with its last check.
type HealthHost struct {
	store.SiteHealth
	Site   store.Site
	HTTPS  bool
	Result health.Result
	// Stopped: this domain, or the whole site, was stopped on purpose.
	Stopped bool
}

// Pending: failed once, not confirmed (nor reported) yet.
func (h HealthHost) Pending() bool { return h.State == health.Down && !h.Alerted }

// HealthHosts lists every hosted domain.
func (m *Manager) HealthHosts() ([]HealthHost, error) {
	list, err := m.Store.Sites()
	if err != nil {
		return nil, err
	}
	extra, err := m.Store.AllSiteHosts()
	if err != nil {
		return nil, err
	}
	known, err := m.Store.SitesHealth()
	if err != nil {
		return nil, err
	}
	var out []HealthHost
	add := func(s store.Site, host string, ssl, stopped bool) {
		h := HealthHost{SiteHealth: store.SiteHealth{Host: host, SiteID: s.ID, Path: "/"}, Site: s, HTTPS: ssl || m.SharedCert(host) != "", Stopped: stopped}
		if k, ok := known[host]; ok && k.SiteID == s.ID {
			h.SiteHealth = k
			_ = json.Unmarshal([]byte(k.Result), &h.Result)
		}
		out = append(out, h)
	}
	guarded := m.gateKeys() // closed to the check too
	for _, s := range list {
		off := guarded[s.ID] != ""
		add(s, s.Domain, s.SSL, s.Stopped() || off)
		for _, h := range extra[s.ID] {
			add(s, h.Host, h.SSL, s.Suspended || h.Stopped || off)
		}
	}
	return out, nil
}

// SetHealthOptions changes how a domain of a site is checked.
func (m *Manager) SetHealthOptions(siteID int64, host, path string, off bool) error {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "/"
	}
	if err := health.ValidPath(path); err != nil {
		return err
	}
	list, err := m.HealthHosts()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(list, func(h HealthHost) bool { return h.SiteID == siteID && h.Host == host }) {
		return store.ErrNotFound
	}
	return m.Store.SetHealthOptions(siteID, host, path, off)
}

func (m *Manager) prober() *health.Prober {
	if m.Health != nil {
		return m.Health
	}
	return &health.Prober{PublicIP: m.PublicIP}
}

// healthDue lists the domains whose turn it is.
func (m *Manager) healthDue(now time.Time) ([]HealthHost, error) {
	every := time.Duration(m.HealthMinutes()) * time.Minute
	if every == 0 {
		return nil, nil
	}
	all, err := m.HealthHosts()
	if err != nil {
		return nil, err
	}
	m.pruneHealth(all)
	return slices.DeleteFunc(all, func(h HealthHost) bool {
		if h.Off || h.Stopped || m.cloudQuiet(&h.Site) || now.Sub(h.Site.CreatedAt) < healthGrace {
			return true
		}
		wait := every
		if h.State == health.Down {
			wait = time.Minute // to confirm it, or to see it back soon
		}
		// The rounds are not exactly a minute apart.
		return now.Sub(h.CheckedAt) < wait-20*time.Second
	}), nil
}

// pruneHealth forgets domains that are no longer hosted.
func (m *Manager) pruneHealth(all []HealthHost) {
	known, err := m.Store.SitesHealth()
	if err != nil {
		return
	}
	for _, h := range all {
		if known[h.Host].SiteID == h.Site.ID {
			delete(known, h.Host)
		}
	}
	for host := range known {
		_ = m.Store.DeleteHealth(host)
	}
}

// HealthLoop checks the domains until ctx ends.
func (m *Manager) HealthLoop(ctx context.Context) {
	// After a boot or an update the sites need a moment.
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		due, err := m.healthDue(time.Now())
		if err != nil {
			log.Printf("health check: %v", err)
		}
		m.CheckHealth(ctx, due)
		t.Reset(time.Minute)
	}
}

// CheckHealth checks domains now, records the results and tells the admin
// what went down or came back.
func (m *Manager) CheckHealth(ctx context.Context, list []HealthHost) {
	if len(list) == 0 {
		return
	}
	m.healthMu.Lock()
	defer m.healthMu.Unlock()
	p := m.prober()
	results := make([]health.Result, len(list))
	var wg sync.WaitGroup
	slots := make(chan struct{}, healthParallel)
	for i := range list {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			c, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			results[i] = p.Check(c, health.Target{Host: list[i].Host, Path: list[i].Path, HTTPS: list[i].HTTPS})
			m.explainCF(c, &list[i], &results[i])
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return // stopped half way: these results mean nothing
	}
	var down, up []healthChange
	for i := range list {
		c, err := m.recordHealth(list[i], results[i], time.Now())
		if err != nil {
			log.Printf("health check %s: %v", list[i].Host, err)
			continue
		}
		switch {
		case c == nil:
		case c.up:
			up = append(up, *c)
		default:
			down = append(down, *c)
		}
	}
	if m.Notify == nil {
		return
	}
	if s, b := healthNotice(down, false); s != "" {
		m.Notify(s, b)
	}
	if s, b := healthNotice(up, true); s != "" {
		m.Notify(s, b)
	}
}

type healthChange struct {
	host string
	up   bool
	res  health.Result
	was  time.Duration // how long it was down
}

// recordHealth saves a result; it returns what the admin must hear, if anything.
func (m *Manager) recordHealth(h HealthHost, r health.Result, now time.Time) (*healthChange, error) {
	// Another check may have ended since the list was made.
	cur, err := m.Store.SiteHealth(h.SiteID, h.Host)
	if err != nil {
		return nil, err
	}
	if cur.Path != h.Path || cur.Off {
		return nil, nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	state := r.State
	if r.Unset() && !cur.WasUp {
		state = StateSetup
	}
	var c *healthChange
	next := cur
	next.CheckedAt, next.Result = now, string(b)
	if state != cur.State {
		next.State, next.Since = state, now
	}
	switch state {
	case health.Unknown:
		// Says nothing about the site: what was known stays, alert included.
		next.State, next.Since = cur.State, cur.Since
		if cur.State != health.Down {
			next.State = state
		}
	case health.Down:
		next.Fails++
		if next.Fails >= healthFails && !cur.Alerted {
			next.Alerted = true
			c = &healthChange{host: h.Host, res: r}
		}
	default:
		next.Fails, next.Alerted = 0, false
		next.WasUp = cur.WasUp || state != StateSetup
		if cur.Alerted {
			c = &healthChange{host: h.Host, up: true, res: r, was: now.Sub(cur.Since)}
		}
	}
	saved, err := m.Store.SaveHealthCheck(next)
	if err != nil || !saved || c == nil {
		return nil, err
	}
	msg := r.Message
	if c.up {
		msg = "Merge din nou, după " + lasted(c.was)
	}
	return c, m.Store.AddHealthEvent(store.HealthEvent{SiteID: h.SiteID, Host: h.Host, At: now, Up: c.up, Message: msg})
}

// healthNotice writes one message for all the domains of a round: when the
// web server stops, every site goes down at once.
func healthNotice(l []healthChange, up bool) (subject, body string) {
	var b strings.Builder
	switch {
	case len(l) == 0:
		return "", ""
	case up && len(l) == 1:
		return "✅ " + l[0].host + " merge din nou", fmt.Sprintf("A fost căzut %s.\n%s", lasted(l[0].was), l[0].res.Message)
	case up:
		for _, c := range l {
			fmt.Fprintf(&b, "✅ %s, după %s\n", c.host, lasted(c.was))
		}
		return fmt.Sprintf("✅ %d site-uri merg din nou", len(l)), b.String()
	case len(l) == 1:
		c := l[0]
		subject = "🔴 " + c.host + " nu merge"
		if c.res.LinkTrouble() {
			subject = "🔴 " + c.host + ": problemă între Cloudflare și server"
		}
		b.WriteString(c.res.Message + ".\n\nTraseu:\n")
		for _, h := range c.res.Hops {
			fmt.Fprintf(&b, "%s %s", hopMark(h.State), h.Name)
			if h.Detail != "" {
				b.WriteString(": " + h.Detail)
			}
			b.WriteByte('\n')
		}
		if len(c.res.Route) > 0 {
			b.WriteString("\nRuta de la server spre Cloudflare:\n")
			for _, h := range c.res.Route {
				b.WriteString(RouteLine(h) + "\n")
			}
		}
		if c.res.Advice != "" {
			b.WriteString("\nCe poți face: " + c.res.Advice + "\n")
		}
		b.WriteString("\nDetalii: panel → Health check")
		return subject, b.String()
	}
	for _, c := range l {
		fmt.Fprintf(&b, "🔴 %s: %s\n", c.host, c.res.Message)
	}
	b.WriteString("\nDetalii: panel → Health check")
	return fmt.Sprintf("🔴 %d site-uri nu merg", len(l)), b.String()
}

func lasted(d time.Duration) string {
	if d < time.Minute {
		return "mai puțin de un minut"
	}
	return sysinfo.Uptime(d)
}

func hopMark(state string) string {
	switch state {
	case health.OK:
		return "✅"
	case health.Down:
		return "❌"
	case health.Warn:
		return "⚠️"
	}
	return "▫️"
}

// RouteLine is one router of the path, for people.
func RouteLine(h health.RouteHop) string {
	if h.Addr == "" {
		return fmt.Sprintf("%2d  *", h.TTL)
	}
	return fmt.Sprintf("%2d  %s  %.1f ms", h.TTL, h.Addr, h.MS)
}

// explainCF looks at the domain's record in Cloudflare when visitors get an
// error through it: an old address there is the usual reason, and Cloudflare
// hides it from everyone else.
func (m *Manager) explainCF(ctx context.Context, h *HealthHost, r *health.Result) {
	if !r.Cloudflare || r.Cause != health.CauseLink && r.Cause != health.CauseCF {
		return
	}
	c, err := m.dns()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	zone, _, err := c.ZoneFor(ctx, h.Host)
	if err != nil {
		return
	}
	recs, err := c.ListRecords(ctx, zone)
	if err != nil {
		return
	}
	me, err := netip.ParseAddr(m.PublicIP())
	if err != nil {
		return
	}
	var wrong []string
	found := false
	for _, rec := range recs {
		if !strings.EqualFold(rec.Name, h.Host) || rec.Type != "A" && rec.Type != "AAAA" {
			continue
		}
		a, err := netip.ParseAddr(rec.Content)
		if err != nil || a.Is4() != me.Is4() {
			continue
		}
		found = true
		if a != me {
			wrong = append(wrong, rec.Content)
		}
	}
	if len(wrong) > 0 {
		r.Advice = fmt.Sprintf("Cauza probabilă: în Cloudflare, %s duce la %s, iar IP-ul acestui server e %s. Corectează înregistrarea A. %s", h.Host, strings.Join(wrong, ", "), me, r.Advice)
	} else if found {
		r.Advice = fmt.Sprintf("IP-ul din Cloudflare e corect (%s). %s", me, r.Advice)
	}
}
