package shield

import (
	"net/netip"

	"github.com/vadikonline1/shared-hosting/internal/waf"
)

// WAFHit counts a request that the web filter found hostile. Most of these
// are sent in a form, where the web log shows nothing.
func (e *Engine) WAFHit(h waf.Hit) {
	if h.IP.IsLoopback() {
		return
	}
	ev := Event{IP: h.IP, Rule: "web_waf", Site: h.Site, Proxied: h.Proxied,
		Detail: clip(h.Site + ": " + h.Method + " " + h.Path + " → " + waf.KindName(h.Kind))}
	e.Observe(ev)
	// What the web log shows too is counted from there.
	r := Request{IP: h.IP, Method: h.Method, URI: h.URI, Path: unescape(h.Path), Status: 403}
	for _, o := range r.Events() {
		if o.Rule == "web_attack" || o.Rule == "web_probe" {
			return
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	if e.settings.Mode == ModeOff || !e.settings.Rules["web_waf"].On || e.allowed(netip.PrefixFrom(h.IP, h.IP.BitLen())) {
		return
	}
	now := e.now()
	w := e.watchLocked(h.Site)
	w.roll(now.Unix()/60, e.settings.SiteFlood)
	e.hostileLocked(h.Site, w, ev, now)
}
