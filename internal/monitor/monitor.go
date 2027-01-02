// Package monitor watches the server and sends notifications (e-mail,
// Telegram) when something changes state: a service stops or comes back,
// the disk or memory fills up, the load stays high, an update ran. Only
// changes are sent, plus an optional daily summary.
package monitor

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
)

// Services the panel depends on; only those installed and enabled are
// watched. Reading their state needs no privileges.
var DefaultServices = []string{
	"lsws", "mariadb", "postgresql", "named", "exim4", "exim", "dovecot", "rspamd", "redis-server", "redis", "valkey",
	"hpapps-docker", "hpanel-cron", "hpanel-python", "hpanel-ols-reload.path", "hpanel-firewall-apply.path",
	"hpanel-siteusers.path", "hpanel-services.path", "hpanel-mail-reload.path", "hpanel-dns-apply.path", "hpanel-malware.path", "hpanel-shield", "hpanel-os-update.timer",
	"clamav-daemon", "clamd@scan",
}

type Monitor struct {
	Read     func() sysinfo.Info
	Services func(ctx context.Context) map[string]string // unit -> ActiveState of enabled units
	Update   func() map[string]string                    // update-status file
	Notify   func(subject, body string)
	// Seen/MarkSeen persist the last update status notified (survives the
	// restart an update causes).
	Seen     func() string
	MarkSeen func(string)
	// System describes the last system update (key, subject, body); the
	// key is kept like Seen.
	System     func() (key, subject, body string)
	SystemSeen func() string
	SystemMark func(string)
	// SummaryHour sends a daily summary at this local hour; <0 = off.
	SummaryHour int
	// DailyOn, when set, is asked before each daily summary (Settings).
	DailyOn func() bool
	// Sites is the part of the summary about the sites (nil or "" = none).
	Sites func(now time.Time) string
	// DailySeen/DailyMark keep the day of the last summary, so that a restart
	// in that hour (an update) does not send it again.
	DailySeen func() string
	DailyMark func(string)
	Interval  time.Duration
	Now       func() time.Time

	down      map[string]int // consecutive checks a service was not active
	alerted   map[string]bool
	loadHigh  int
	memHigh   int
	lastDaily string
}

const (
	DiskAlert, DiskOK = 90, 85
	MemAlert, MemOK   = 95, 85
	checksBeforeAlert = 2 // services: ~2 minutes
	loadChecks        = 5 // load: ~5 minutes above 2× CPUs
	memChecks         = 3
)

func (m *Monitor) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Run checks every Interval until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	if m.Interval == 0 {
		m.Interval = time.Minute
	}
	t := time.NewTicker(m.Interval)
	defer t.Stop()
	for {
		m.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Monitor) set(key string, on bool, subject, body, okSubject string) {
	if m.alerted == nil {
		m.alerted = map[string]bool{}
	}
	switch {
	case on && !m.alerted[key]:
		m.alerted[key] = true
		m.Notify("⚠️ "+subject, body)
	case !on && m.alerted[key]:
		m.alerted[key] = false
		m.Notify("✅ "+okSubject, body)
	}
}

// Check runs one round of checks.
func (m *Monitor) Check(ctx context.Context) {
	if m.down == nil {
		m.down = map[string]int{}
	}
	var info sysinfo.Info
	if m.Read != nil {
		info = m.Read()
		if info.DiskTotal > 0 {
			p := info.DiskPct()
			body := fmt.Sprintf("Disc %s: %d%% folosit (%s din %s).", info.DiskPath, p, gb(info.DiskUsed), gb(info.DiskTotal))
			if p >= DiskAlert {
				m.set("disk", true, "Disc aproape plin", body, "")
			} else if p < DiskOK {
				m.set("disk", false, "", body, "Spațiu pe disc din nou OK")
			}
		}
		if info.MemTotal > 0 {
			p := info.MemPct()
			if p >= MemAlert {
				m.memHigh++
			} else {
				m.memHigh = 0
			}
			body := fmt.Sprintf("Memorie: %d%% folosită (%s din %s).", p, gb(info.MemUsed), gb(info.MemTotal))
			if m.memHigh >= memChecks {
				m.set("mem", true, "Memorie aproape plină", body, "")
			} else if p < MemOK {
				m.set("mem", false, "", body, "Memoria din nou OK")
			}
		}
		if info.CPUs > 0 {
			if info.Load1 > 2*float64(info.CPUs) {
				m.loadHigh++
			} else {
				m.loadHigh = 0
			}
			body := fmt.Sprintf("Load: %.2f / %.2f / %.2f la %d CPU.", info.Load1, info.Load5, info.Load15, info.CPUs)
			if m.loadHigh >= loadChecks {
				m.set("load", true, "Server foarte încărcat", body, "")
			} else if info.Load1 < float64(info.CPUs) {
				m.set("load", false, "", body, "Încărcarea serverului a revenit la normal")
			}
		}
	}
	if m.Services != nil {
		states := m.Services(ctx)
		for unit, st := range states {
			if st == "active" || st == "activating" || st == "reloading" {
				m.down[unit] = 0
				m.set("svc:"+unit, false, "", "Serviciul "+unit+" rulează din nou.", "Serviciul "+unit+" a repornit")
				continue
			}
			m.down[unit]++
			if m.down[unit] >= checksBeforeAlert {
				m.set("svc:"+unit, true, "Serviciul "+unit+" e oprit", "Stare: "+st+". Verifică: journalctl -u "+unit, "")
			}
		}
	}
	m.checkUpdate()
	if m.System != nil {
		if key, subject, body := m.System(); key != "" && key != m.SystemSeen() {
			m.SystemMark(key)
			if subject != "" {
				m.Notify(subject, body)
			}
		}
	}
	m.daily(info, ctx)
}

// mergeSubject is the subject of a GitHub merge commit. Updates come only from
// main; the branch named here is the one merged into it. An update.sh from
// before this was cleaned up still writes it for the update that replaces it.
var mergeSubject = regexp.MustCompile(`Merge pull request (#\d+) from [^\s)]+`)

func (m *Monitor) checkUpdate() {
	if m.Update == nil || m.Seen == nil || m.MarkSeen == nil {
		return
	}
	st := m.Update()
	key := st["checked"] + "|" + st["result"]
	if st["checked"] == "" || key == m.Seen() {
		return
	}
	m.MarkSeen(key)
	switch {
	case st["result"] == "ok" && strings.HasPrefix(st["message"], "la zi"):
		// Nothing new: no message.
	case st["result"] == "ok":
		now := "commit " + st["commit"]
		if st["number"] != "" {
			now = "acum versiunea " + st["number"]
		}
		m.Notify("🔄 Panel actualizat", mergeSubject.ReplaceAllString(st["message"], "main, PR $1")+" ("+now+")")
	default:
		m.Notify("⚠️ Actualizare eșuată", st["result"]+": "+st["message"])
	}
}

func (m *Monitor) daily(info sysinfo.Info, ctx context.Context) {
	if m.SummaryHour < 0 || (m.DailyOn != nil && !m.DailyOn()) {
		return
	}
	now := m.now()
	day := now.Format("2006-01-02")
	if now.Hour() != m.SummaryHour || m.lastDaily == day || (m.DailySeen != nil && m.DailySeen() == day) {
		return
	}
	m.lastDaily = day
	if m.DailyMark != nil {
		m.DailyMark(day)
	}
	var b strings.Builder
	if info.CPUs > 0 {
		fmt.Fprintf(&b, "Uptime: %s\nLoad: %.2f (%d CPU)\n", info.Uptime.Round(time.Minute), info.Load1, info.CPUs)
	}
	if info.MemTotal > 0 {
		fmt.Fprintf(&b, "Memorie: %d%%\n", info.MemPct())
	}
	if info.DiskTotal > 0 {
		fmt.Fprintf(&b, "Disc: %d%% (%s liber)\n", info.DiskPct(), gb(info.DiskTotal-info.DiskUsed))
	}
	if m.Services != nil {
		states := m.Services(ctx)
		var bad []string
		for u, s := range states {
			if s != "active" {
				bad = append(bad, u+" ("+s+")")
			}
		}
		sort.Strings(bad)
		if len(bad) == 0 {
			fmt.Fprintf(&b, "Servicii: toate %d active\n", len(states))
		} else {
			fmt.Fprintf(&b, "Servicii oprite: %s\n", strings.Join(bad, ", "))
		}
	}
	if m.Sites != nil {
		if t := m.Sites(now); t != "" {
			b.WriteString("\n" + t)
		}
	}
	m.Notify("📊 Raport zilnic", b.String())
}

func gb(b uint64) string { return fmt.Sprintf("%.1f GB", float64(b)/(1<<30)) }

// SystemdStates returns the ActiveState of the given units that are
// installed and enabled (systemctl show, no privileges needed).
func SystemdStates(ctx context.Context, units []string) map[string]string {
	args := append([]string{"show", "--property=Id,ActiveState,UnitFileState", "--"}, units...)
	out, _ := exec.CommandContext(ctx, "systemctl", args...).Output()
	return parseShow(out)
}

func parseShow(out []byte) map[string]string {
	res := map[string]string{}
	var id, active, file string
	flush := func() {
		if id != "" && (file == "enabled" || file == "static" || file == "enabled-runtime") {
			res[strings.TrimSuffix(id, ".service")] = active
		}
		id, active, file = "", "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "Id":
			id = v
		case "ActiveState":
			active = v
		case "UnitFileState":
			file = v
		}
	}
	flush()
	return res
}
