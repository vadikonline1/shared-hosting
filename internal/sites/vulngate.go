package sites

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gate"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// A site that anyone could take over is first guarded: people get in after a
// check of their browser, robots and scripts do not (package gate), and the
// owner can update it as usual. It stops when the days given for that are
// over.

// SettingVulnDays is for how many days (0 = stopped at once).
const SettingVulnDays = "vuln_days"

const vulnDaysMax = 7

// VulnDays returns for how many days a vulnerable site stays open to people.
func (m *Manager) VulnDays() int {
	if n, err := strconv.Atoi(m.Store.Setting(SettingVulnDays)); err == nil && n >= 0 && n <= vulnDaysMax {
		return n
	}
	return vulnDaysMax
}

// SetVulnDays changes it for the sites found from now on.
func (m *Manager) SetVulnDays(n int) error {
	if n < 0 || n > vulnDaysMax {
		return fmt.Errorf("alege între 0 și %d zile", vulnDaysMax)
	}
	return m.Store.SetSetting(SettingVulnDays, strconv.Itoa(n))
}

// gateKeys are the secrets of the guarded sites.
func (m *Manager) gateKeys() map[int64]string {
	out := map[int64]string{}
	list, err := m.Store.OpenVulnBlocks()
	if err != nil {
		log.Printf("vulnerabilități: %v", err)
	}
	for _, b := range list {
		out[b.SiteID] = b.GateKey
	}
	return out
}

// GateKey is the secret of the guarded site that serves a host ("" = none).
func (m *Manager) GateKey(host string) string {
	keys := m.gateKeys()
	if len(keys) == 0 {
		return ""
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	bare := strings.TrimPrefix(host, "www.")
	list, err := m.Store.Sites()
	if err != nil {
		return ""
	}
	hosts, err := m.Store.AllSiteHosts()
	if err != nil {
		return ""
	}
	wild := ""
	for _, s := range list {
		for _, h := range hosts[s.ID] {
			if h.Host == host || h.Host == bare {
				return keys[s.ID]
			}
		}
		if s.Domain == host || s.Domain == bare {
			return keys[s.ID]
		}
		if s.Wildcard && strings.HasSuffix(host, "."+s.Domain) {
			wild = keys[s.ID]
		}
	}
	return wild
}

// openVulnBlock gives a blocked site the days to be updated in, from now.
func (m *Manager) openVulnBlock(ctx context.Context, b store.VulnBlock, days int) (time.Time, error) {
	until := time.Now().AddDate(0, 0, days)
	if err := m.Store.SetVulnBlockOpen(b.ID, until, cmp.Or(b.GateKey, gate.NewKey())); err != nil {
		return until, err
	}
	if b.Open() {
		return until, nil
	}
	return until, m.resume(ctx, b.SiteID, b.WasSuspended)
}

// ReopenVulnBlock gives a blocked site all the days again.
func (m *Manager) ReopenVulnBlock(ctx context.Context, id int64) error {
	b, err := m.Store.ActiveVulnBlock(id)
	if err != nil {
		return errors.New("site-ul nu e blocat pentru vulnerabilități")
	}
	_, err = m.openVulnBlock(ctx, b, vulnDaysMax)
	return err
}

// VulnWindows opens the sites that were stopped without having had any days,
// stops those whose days are over and renews the cookies of the others.
func (m *Manager) VulnWindows(ctx context.Context) error {
	if !m.vulnMu.TryLock() {
		return nil // a scan is running; the next round is soon
	}
	defer m.vulnMu.Unlock()
	blocks, err := m.Store.ActiveVulnBlocks()
	if err != nil {
		return err
	}
	now, guarded := time.Now(), false
	for _, b := range blocks {
		if err := m.vulnWindow(ctx, b, now); err != nil {
			log.Printf("vulnerabilități, site %d: %v", b.SiteID, err)
		}
		guarded = guarded || b.Open()
	}
	if d := gate.Day(now); guarded && m.gateDay.Load() != d {
		return m.Apply()
	}
	return nil
}

func (m *Manager) vulnWindow(ctx context.Context, b store.VulnBlock, now time.Time) error {
	site, err := m.Store.Site(b.SiteID)
	if err != nil {
		return err
	}
	switch {
	case b.OpenUntil.IsZero() && m.VulnDays() > 0 && m.VulnPause():
		until, err := m.openVulnBlock(ctx, b, m.VulnDays())
		if err != nil {
			return err
		}
		m.tellSite(site.ID, "🔓 "+site.Domain+": deschis pentru actualizare până la "+vulnDate(until),
			"Problema nu e rezolvată: "+b.Reason+".\n\n"+vulnOpenText(until)+"\n\nDupă actualizare intră în panel → Vulnerabilități și apasă „Am remediat, verifică”.", "/vulns", true)
	case b.Open() && !now.Before(b.OpenUntil):
		if err := m.Store.CloseVulnBlock(b.ID, m.stoppedByHand(site)); err != nil {
			return err
		}
		if !site.Suspended {
			if err := m.suspend(ctx, site.ID, true); err != nil {
				return err
			}
		}
		log.Printf("vulnerabilități: %s oprit: termenul a trecut", site.Domain)
		m.tellSite(site.ID, "⛔ "+site.Domain+" a fost oprit: termenul pentru actualizare a trecut",
			"Problema: "+b.Reason+".\n\n"+vulnPausedText+"\n\nFișierele se pot modifica în continuare din panel, SFTP sau Git. După remediere apasă „Am remediat, verifică”.", "/vulns", true)
	}
	return nil
}

func vulnDate(t time.Time) string { return t.Format("02.01.2006 15:04") }

func vulnOpenText(until time.Time) string {
	return "Site-ul e închis pentru boți și scripturi: prin această problemă oricine din Internet îl poate prelua. Oamenii intră în continuare, și în administrare, după o verificare automată a browserului. " +
		"Cât durează, nu funcționează confirmările automate de plată, API-urile și aplicațiile care se conectează la site.\n" +
		"Termen pentru actualizare: " + vulnDate(until) + ". După el site-ul se oprește de tot până la remediere."
}
