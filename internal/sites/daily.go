package sites

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// DailyReport is the sites' part of the daily summary: what happened in the
// last day and what still waits for the administrator.
func (m *Manager) DailyReport(now time.Time) string {
	since := now.Add(-24 * time.Hour)
	all, err := m.Store.Sites()
	if err != nil {
		return ""
	}
	name := map[int64]string{}
	var stopped []string
	for _, s := range all {
		name[s.ID] = s.Domain
		if s.Suspended {
			stopped = append(stopped, s.Domain)
			continue
		}
		hosts, _ := m.HostStates(s.ID)
		for _, h := range hosts {
			if h.Stopped {
				stopped = append(stopped, h.Host)
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Site-uri: %d", len(all))
	if len(stopped) > 0 {
		fmt.Fprintf(&b, ", oprite: %s", names(stopped))
	}
	b.WriteString("\n")

	if hs, err := m.Store.SitesHealth(); err == nil {
		var down []string
		for _, h := range hs {
			if h.Alerted && !h.Off {
				down = append(down, h.Host)
			}
		}
		if len(down) > 0 {
			fmt.Fprintf(&b, "Nu merg acum: %s\n", names(down))
		}
	}
	if as, err := m.Store.Attacks(0, 1000); err == nil {
		n, hits := 0, 0
		var hit []string
		for _, a := range as {
			if a.Last.After(since) || a.Active() {
				n, hits = n+1, hits+a.Hits
				hit = append(hit, name[a.SiteID])
			}
		}
		if n > 0 {
			fmt.Fprintf(&b, "Atacuri în 24 h: %d, cu %d cereri ostile (%s)\n", n, hits, names(hit))
		} else {
			b.WriteString("Atacuri în 24 h: niciunul\n")
		}
	}
	if bans, err := m.Store.IPBans(now); err == nil && len(bans) > 0 {
		fmt.Fprintf(&b, "Adrese blocate acum: %d\n", len(bans))
	}
	if n := m.Store.VulnBlockCount(); n > 0 {
		fmt.Fprintf(&b, "Site-uri blocate pentru vulnerabilități: %d\n", n)
	}
	if n := m.Store.OpenMalwareCount(0); n > 0 {
		fmt.Fprintf(&b, "Fișiere periculoase de verificat (Antivirus): %d\n", n)
	}
	if q, err := m.Store.QuarantinedSites(); err == nil && len(q) > 0 {
		fmt.Fprintf(&b, "Site-uri în carantina de e-mail: %d\n", len(q))
	}
	if runs, err := m.Store.BackupRuns(2000); err == nil {
		ok := 0
		var bad []string
		for _, r := range runs {
			if r.StartedAt.Before(since) || r.FinishedAt.IsZero() {
				continue
			}
			if r.OK {
				ok++
			} else {
				bad = append(bad, r.Site)
			}
		}
		switch {
		case len(bad) > 0:
			fmt.Fprintf(&b, "Backup în 24 h: %d reușite, %d eșuate (%s)\n", ok, len(bad), names(bad))
		case ok > 0:
			fmt.Fprintf(&b, "Backup în 24 h: %d reușite\n", ok)
		default:
			b.WriteString("Backup în 24 h: niciunul\n")
		}
	}
	return b.String()
}

// names joins names, each once, at most ten.
func names(l []string) string {
	sort.Strings(l)
	var out []string
	for i, s := range l {
		if s != "" && (i == 0 || l[i-1] != s) {
			out = append(out, s)
		}
	}
	if len(out) > 10 {
		out = append(out[:10], fmt.Sprintf("încă %d", len(out)-10))
	}
	return strings.Join(out, ", ")
}
