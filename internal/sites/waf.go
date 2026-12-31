package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/shield"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/waf"
)

// SettingWAF is the web filter's mode on sites without their own choice.
const SettingWAF = "waf"

const (
	wafDays   = 30  // days kept
	wafKeep   = 500 // events kept per site
	wafBatch  = 200 // events saved per flush; under a flood the rest is only counted
	wafMaxLog = 1 << 20
)

// WAFOn reports whether the web server has the filter's module.
func (m *Manager) WAFOn() bool { return m.OLS != nil && m.OLS.WAFOn() }

// WAFDefault is the server's mode: attacks are refused until chosen otherwise.
func (m *Manager) WAFDefault() string {
	if v := waf.Mode(m.Store.Setting(SettingWAF)); v != "" {
		return v
	}
	return waf.Block
}

// WAFMode is a site's mode.
func (m *Manager) WAFMode(s *store.Site) string {
	if v := waf.Mode(s.WAF); v != "" {
		return v
	}
	if IsCloud(s) {
		// People upload any file here, and OpenCloud's API is not a form: the
		// rules would stop good uploads, and it has no PHP or SQL to protect.
		return waf.Off
	}
	return m.WAFDefault()
}

// SetWAFDefault changes the server's mode.
func (m *Manager) SetWAFDefault(mode string) error {
	if waf.Mode(mode) == "" {
		return fmt.Errorf("mod necunoscut")
	}
	if err := m.Store.SetSetting(SettingWAF, mode); err != nil {
		return err
	}
	return m.Apply()
}

// SetSiteWAF changes a site's mode; "" follows the server again.
func (m *Manager) SetSiteWAF(id int64, mode string) error {
	if mode != "" && waf.Mode(mode) == "" {
		return fmt.Errorf("mod necunoscut")
	}
	if err := m.Store.SetSiteWAF(id, mode); err != nil {
		return err
	}
	return m.Apply()
}

// WAFAllow lets through requests like one that was stopped by mistake: the
// rules that stopped it no longer apply to that page.
func (m *Manager) WAFAllow(site *store.Site, event int64) ([]waf.Skip, error) {
	e, err := m.Store.WAFEvent(site.Slug, event)
	if err != nil {
		return nil, fmt.Errorf("cererea nu mai e în jurnal")
	}
	var rules []waf.Rule
	if err := json.Unmarshal([]byte(e.Rules), &rules); err != nil {
		return nil, err
	}
	have := waf.ParseSkips(site.WAFSkip)
	var added []waf.Skip
	for _, r := range rules {
		s, err := waf.NewSkip(r.ID, e.Path)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(have, s) {
			have, added = append(have, s), append(added, s)
		}
	}
	if len(have) > waf.MaxSkips {
		return nil, errors.New("prea multe excepții; dacă site-ul are nevoie de atâtea, alege „Doar înregistrează”")
	}
	if len(added) == 0 {
		return nil, nil
	}
	if err := m.Store.SetSiteWAFSkip(site.ID, waf.FormatSkips(have)); err != nil {
		return nil, err
	}
	return added, m.Apply()
}

// WAFForget removes an exception.
func (m *Manager) WAFForget(site *store.Site, skip string) error {
	have := waf.ParseSkips(site.WAFSkip)
	n := len(have)
	have = slices.DeleteFunc(have, func(s waf.Skip) bool { return s.String() == skip })
	if len(have) == n {
		return fmt.Errorf("excepția nu mai există")
	}
	if err := m.Store.SetSiteWAFSkip(site.ID, waf.FormatSkips(have)); err != nil {
		return err
	}
	return m.Apply()
}

// WAFLoop reads what the filter found, saves it and passes it on (nil =
// nobody), until ctx ends.
func (m *Manager) WAFLoop(ctx context.Context, found func(waf.Hit)) {
	if m.OLS == nil || m.OLS.WAFLog == "" {
		return
	}
	var mu sync.Mutex
	days := map[store.WAFDay]store.WAFCount{}
	var events []store.WAFEvent
	go shield.Tail(ctx, m.OLS.WAFLog, func(l string) {
		h, ok := waf.Parse(l)
		if !ok {
			return
		}
		now := time.Now()
		mu.Lock()
		k := store.WAFDay{Day: now.UTC().Truncate(24 * time.Hour).Unix(), Site: h.Site, Kind: h.Kind}
		c := days[k]
		c.Hits++
		if h.Blocked {
			c.Blocked++
		}
		days[k] = c
		if len(events) < wafBatch {
			r, _ := json.Marshal(h.Rules)
			events = append(events, store.WAFEvent{At: now, Site: h.Site, IP: h.IP.String(), Method: cut(h.Method, 20), Path: cut(h.Path, 300),
				Kind: h.Kind, Rules: string(r), Blocked: h.Blocked})
		}
		mu.Unlock()
		if found != nil {
			found(h)
		}
	})
	flush := func() {
		mu.Lock()
		d, ev := days, events
		days, events = map[store.WAFDay]store.WAFCount{}, nil
		mu.Unlock()
		if len(d) == 0 {
			return
		}
		if err := m.Store.AddWAF(d, ev, time.Now().AddDate(0, 0, -wafDays), wafKeep); err != nil {
			log.Printf("waf: %v", err)
		}
	}
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case <-t.C:
			flush()
			// The web server appends to the file it opened, so it is
			// emptied in place. It holds what visitors sent.
			if fi, err := os.Stat(m.OLS.WAFLog); err == nil && (fi.Size() > wafMaxLog || fi.Size() > 0 && time.Since(fi.ModTime()) > time.Minute) {
				if err := os.Truncate(m.OLS.WAFLog, 0); err != nil {
					log.Printf("waf: %v", err)
				}
			}
		}
	}
}

// cut keeps the start of a text, as valid UTF-8.
func cut(s string, n int) string { return strings.ToValidUTF8(s[:min(n, len(s))], "") }

// mayBeWordPress: a PHP site or an application the panel does not know (it can
// be WordPress in a container). Files change without the panel, so a PHP site
// without WordPress now still counts.
func mayBeWordPress(s *store.Site) bool {
	return s.CMS != "laravel" && (s.Kind == "php" || s.Kind == "docker" || s.Kind == "proxy")
}
