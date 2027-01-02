package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gate"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/vulnscan"
)

const (
	// SettingVulnHour is the hour of the nightly scan ("" = the default,
	// "off" = no scan by itself).
	SettingVulnHour = "vuln_hour"
	// SettingVulnPause "off": sites are never paused, only reported.
	SettingVulnPause = "vuln_pause"
	settingVulnLast  = "vuln_last" // day of the last nightly scan

	vulnHourDefault = 2
	// A scan missed by more than this waits for the next night: it may pause
	// sites, which nobody expects at noon after an update of the panel.
	vulnWindow = 3
	// Known problems are repeated this often while they stay.
	vulnRemind = 7 * day
)

// VulnHours are the hours the scan can start at.
var VulnHours = []int{0, 1, 2, 3, 4, 5}

// VulnHour returns the hour of the nightly scan (-1 = off).
func (m *Manager) VulnHour() int {
	v := m.Store.Setting(SettingVulnHour)
	if v == "off" {
		return -1
	}
	if n, err := strconv.Atoi(v); err == nil && slices.Contains(VulnHours, n) {
		return n
	}
	return vulnHourDefault
}

// VulnPause reports whether sites anyone can take over are paused.
func (m *Manager) VulnPause() bool { return m.Store.Setting(SettingVulnPause) != "off" }

// SetVulnSettings saves both settings.
func (m *Manager) SetVulnSettings(hour int, pause bool) error {
	v, p := strconv.Itoa(hour), "on"
	if hour == -1 {
		v = "off"
	} else if !slices.Contains(VulnHours, hour) {
		return errors.New("oră invalidă")
	}
	if !pause {
		p = "off"
	}
	if err := m.Store.SetSetting(SettingVulnHour, v); err != nil {
		return err
	}
	return m.Store.SetSetting(SettingVulnPause, p)
}

// SiteVulns is what is known about a site.
type SiteVulns struct {
	Site   store.Site
	At     time.Time // zero = never scanned
	Report vulnscan.Report
	// Open are the findings without what an admin accepted; Accepted the rest.
	Open     []vulnscan.Finding
	Accepted []AcceptedVulns
	Block    *store.VulnBlock
}

// AcceptedVulns are the accepted vulnerabilities of one component.
type AcceptedVulns struct {
	vulnscan.Component
	IDs      []string
	By, Note string
}

// Takeovers are the open findings through which anyone can take the site over.
func (v SiteVulns) Takeovers() []vulnscan.Finding {
	var out []vulnscan.Finding
	for _, f := range v.Open {
		if f.Vulns[0].Takeover { // sorted first
			out = append(out, f)
		}
	}
	return out
}

// Checkable reports whether the panel can see what the site runs.
func (v SiteVulns) Checkable() bool { return v.Site.Kind != "static" && v.Site.Kind != "proxy" }

// Vulns lists all the sites with their last scan.
func (m *Manager) Vulns() ([]SiteVulns, error) {
	list, err := m.Store.Sites()
	if err != nil {
		return nil, err
	}
	scans, err := m.Store.VulnScans()
	if err != nil {
		return nil, err
	}
	accepted, err := m.Store.AcceptedVulns()
	if err != nil {
		return nil, err
	}
	blocks, err := m.Store.VulnBlocks(10000)
	if err != nil {
		return nil, err
	}
	var out []SiteVulns
	for _, s := range list {
		v := SiteVulns{Site: s}
		if sc, ok := scans[s.ID]; ok {
			v.At = sc.At
			_ = json.Unmarshal([]byte(sc.Report), &v.Report)
		}
		v.split(accepted)
		for _, b := range blocks {
			if b.SiteID == s.ID && b.ReleasedAt.IsZero() {
				v.Block = &b
				break
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// VulnsOf is Vulns for one site.
func (m *Manager) VulnsOf(id int64) (SiteVulns, error) {
	list, err := m.Vulns()
	if err != nil {
		return SiteVulns{}, err
	}
	for _, v := range list {
		if v.Site.ID == id {
			return v, nil
		}
	}
	return SiteVulns{}, store.ErrNotFound
}

func (v *SiteVulns) split(accepted []store.VulnAccept) {
	for _, f := range v.Report.Findings {
		a := AcceptedVulns{Component: f.Component}
		open := f
		open.Vulns = slices.DeleteFunc(slices.Clone(f.Vulns), func(x vulnscan.Vuln) bool {
			for _, k := range accepted {
				if k.SiteID == v.Site.ID && k.Component == f.Key() && k.Vuln == x.ID {
					a.IDs, a.By, a.Note = append(a.IDs, x.ID), k.By, k.Note
					return true
				}
			}
			return false
		})
		if len(open.Vulns) > 0 {
			v.Open = append(v.Open, open)
		}
		if len(a.IDs) > 0 {
			v.Accepted = append(v.Accepted, a)
		}
	}
	vulnscan.SortFindings(v.Open)
}

// VulnLoop scans all the sites every night.
func (m *Manager) VulnLoop(ctx context.Context) {
	for {
		if err := m.VulnWindows(ctx); err != nil {
			log.Printf("vulnerabilități: %v", err)
		}
		if m.vulnDue(time.Now()) {
			if err := m.ScanVulns(ctx, 0); err != nil {
				log.Printf("vulnerabilități: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
	}
}

// vulnDue reports, once a night, that it is time.
func (m *Manager) vulnDue(now time.Time) bool {
	h, today := m.VulnHour(), now.Format("2006-01-02")
	if h < 0 || now.Hour() < h || now.Hour() >= h+vulnWindow || m.Store.Setting(settingVulnLast) == today {
		return false
	}
	return m.Store.SetSetting(settingVulnLast, today) == nil
}

// ErrScanning: the scan asked for would run beside another one.
var ErrScanning = errors.New("o verificare rulează deja; încearcă din nou peste câteva minute")

// ScanVulns checks one site, or all of them (id 0), pauses those that anyone
// can take over and tells the admin and the owners what is new.
func (m *Manager) ScanVulns(ctx context.Context, id int64) error {
	if m.VulnSources == nil {
		return errors.New("scanerul nu e disponibil")
	}
	if !m.vulnMu.TryLock() {
		return ErrScanning
	}
	defer m.vulnMu.Unlock()
	list, err := m.Store.Sites()
	if err != nil {
		return err
	}
	ses := vulnscan.NewSession(ctx, *m.VulnSources)
	var told []vulnNews
	found := false
	for _, s := range list {
		if id != 0 && s.ID != id {
			continue
		}
		found = true
		news, err := m.scanSite(ctx, ses, s)
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			log.Printf("vulnerabilități %s: %v", s.Domain, err)
			continue
		}
		if news.changed() {
			told = append(told, news)
			m.tellOwners(news)
		}
	}
	if !found {
		return store.ErrNotFound
	}
	if sub, body := vulnNotice(told, m.PanelURL); sub != "" && m.Notify != nil {
		m.Notify(sub, body)
	}
	return ctx.Err()
}

// siteRuntime is the language version a site runs on.
func siteRuntime(s *store.Site, py string) (c vulnscan.Component, ok bool) {
	c = vulnscan.Component{Eco: vulnscan.EcoRuntime, Path: "."}
	switch s.Kind {
	case "php":
		c.Name, c.Title, c.Version = "php", "PHP", s.PHPVersion
	case "node":
		v, _, _ := strings.Cut(strings.TrimPrefix(s.Image, "node:"), "-")
		c.Name, c.Title, c.Version = "nodejs", "Node.js", v
	case "python":
		c.Name, c.Title, c.Version = "python", "Python", py
	}
	return c, c.Version != ""
}

// newestRuntime is the version the panel offers instead.
func (m *Manager) newestRuntime(name string) string {
	var l []string
	switch name {
	case "php":
		l = m.PHPVersions()
	case "nodejs":
		l = NodeVersions
	case "python":
		l = m.PythonVersions()
	}
	if len(l) == 0 {
		return ""
	}
	return slices.MaxFunc(l, vulnscan.Compare)
}

func (m *Manager) scanSite(ctx context.Context, ses *vulnscan.Session, s store.Site) (vulnNews, error) {
	old, err := m.VulnsOf(s.ID)
	if err != nil {
		return vulnNews{}, err
	}
	comps, unreadable, errs := vulnscan.Detect(ctx, m.OLS.SiteRoot(s.Domain), s.Kind)
	py := ""
	if s.IsPython() {
		if all, err := m.Store.SitePythons(); err == nil {
			py = all[s.ID].Version
		}
	}
	if c, ok := siteRuntime(&s, py); ok {
		comps = append(comps, c)
	}
	rep, unchecked := ses.Check(ctx, comps)
	if ctx.Err() != nil {
		return vulnNews{}, ctx.Err()
	}
	rep.Errors = append(errs, rep.Errors...)
	rep.Unreadable = unreadable[:min(len(unreadable), 20)]
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if v := m.newestRuntime(f.Name); f.Eco == vulnscan.EcoRuntime && v != "" && vulnscan.Compare(v, f.Version) > 0 {
			f.Target, f.NoFix = v, false
		}
	}
	// What could not be read or answered now stays as it was known: closing
	// a directory is not a fix.
	for _, f := range old.Report.Findings {
		i := slices.IndexFunc(comps, func(c vulnscan.Component) bool { return c.Key() == f.Key() })
		if i >= 0 && unchecked[f.Key()] && comps[i].Version == f.Version || i < 0 && (len(errs) > 0 || hidden(f.Path, unreadable)) {
			rep.Findings = append(rep.Findings, f)
		}
	}
	vulnscan.SortFindings(rep.Findings)
	b, err := json.Marshal(rep)
	if err != nil {
		return vulnNews{}, err
	}
	now := time.Now()
	if err := m.Store.SaveVulnScan(s.ID, string(b), now); err != nil {
		return vulnNews{}, err
	}
	cur, err := m.VulnsOf(s.ID)
	if err != nil {
		return vulnNews{}, err
	}
	n := vulnNews{SiteVulns: cur}
	if t := cur.Takeovers(); len(t) > 0 && cur.Block == nil && m.VulnPause() {
		// Whatever goes wrong here, people must still hear about it.
		if err := m.pauseVulnerable(ctx, &s, t); err != nil {
			log.Printf("vulnerabilități %s: oprire site: %v", s.Domain, err)
		}
		if b, err := m.Store.ActiveVulnBlock(s.ID); err == nil {
			n.paused, n.Block = true, &b
		}
	}
	return n, m.markVulnNews(&n, now)
}

// hidden reports whether a component's path, a directory above it or a file
// in it could not be read.
func hidden(p string, unreadable []string) bool {
	return slices.ContainsFunc(unreadable, func(u string) bool {
		return u == p || strings.HasPrefix(p, u+"/") || strings.HasPrefix(u, p+"/")
	})
}

// pauseVulnerable guards a site, or stops it, until its problem is confirmed
// as fixed.
func (m *Manager) pauseVulnerable(ctx context.Context, s *store.Site, t []vulnscan.Finding) error {
	var why []string
	for _, f := range t {
		why = append(why, fmt.Sprintf("%s %s (%s)", f.Title, f.Version, f.Vulns[0].ID))
	}
	if err := m.Store.AddVulnBlock(s.ID, strings.Join(why, ", "), m.stoppedByHand(s)); err != nil {
		return err
	}
	if d := m.VulnDays(); d > 0 {
		b, err := m.Store.ActiveVulnBlock(s.ID)
		if err != nil {
			return err
		}
		log.Printf("vulnerabilități: %s închis pentru boți %d zile: %s", s.Domain, d, strings.Join(why, ", "))
		if err := m.Store.SetVulnBlockOpen(b.ID, time.Now().AddDate(0, 0, d), gate.NewKey()); err != nil {
			return err
		}
		return m.Apply()
	}
	log.Printf("vulnerabilități: %s oprit: %s", s.Domain, strings.Join(why, ", "))
	if s.Suspended {
		return nil
	}
	return m.suspend(ctx, s.ID, true)
}

// stoppedByHand reports whether somebody chose to stop the site, looking
// behind a quarantine or a pause that stopped it after that.
func (m *Manager) stoppedByHand(s *store.Site) bool {
	if q, err := m.Store.ActiveQuarantine(s.ID); err == nil {
		return q.WasSuspended
	}
	if b, err := m.Store.ActiveVulnBlock(s.ID); err == nil && !b.Open() {
		return b.WasSuspended
	}
	return s.Suspended
}

// resume starts a site after a quarantine or a pause ended, unless the other
// one still holds it or it was stopped by hand before.
func (m *Manager) resume(ctx context.Context, id int64, byHand bool) error {
	if _, err := m.Store.ActiveQuarantine(id); err == nil || byHand {
		return nil
	}
	if b, err := m.Store.ActiveVulnBlock(id); err == nil && !b.Open() {
		return nil
	}
	return m.suspend(ctx, id, false)
}

// ConfirmVulnFix is the owner saying that the problem is solved: the site is
// scanned again and starts only if that is true.
func (m *Manager) ConfirmVulnFix(ctx context.Context, id int64, by string) error {
	if _, err := m.Store.ActiveVulnBlock(id); err != nil {
		return errors.New("site-ul nu e blocat pentru vulnerabilități")
	}
	if err := m.ScanVulns(ctx, id); err != nil {
		return err
	}
	v, err := m.VulnsOf(id)
	if err != nil {
		return err
	}
	if t := v.Takeovers(); len(t) > 0 {
		f := t[0]
		return fmt.Errorf("site-ul rămâne blocat: %s %s e încă vulnerabil (%s). %s", f.Title, f.Version, f.Vulns[0].ID, VulnAdvice(f))
	}
	if len(v.Report.Errors) > 0 {
		return fmt.Errorf("site-ul rămâne blocat: verificarea nu a fost completă (%s). Încearcă din nou peste câteva minute", strings.Join(v.Report.Errors, "; "))
	}
	return m.releaseVuln(ctx, v, by, "remedierea a fost confirmată și verificată")
}

// ReleaseVulnBlock starts a paused site although the problem is there: an
// admin takes the risk, for the vulnerabilities known now.
func (m *Manager) ReleaseVulnBlock(ctx context.Context, id int64, by, note string) error {
	v, err := m.VulnsOf(id)
	if err != nil {
		return err
	}
	if v.Block == nil {
		return errors.New("site-ul nu e blocat pentru vulnerabilități")
	}
	if note == "" {
		return errors.New("scrie de ce deblochezi site-ul fără remediere")
	}
	for _, f := range v.Takeovers() {
		for _, x := range f.Vulns {
			if x.Takeover {
				if err := m.Store.AcceptVuln(store.VulnAccept{SiteID: id, Component: f.Key(), Vuln: x.ID, By: by, Note: note}); err != nil {
					return err
				}
			}
		}
	}
	return m.releaseVuln(ctx, v, by, "risc acceptat: "+note)
}

func (m *Manager) releaseVuln(ctx context.Context, v SiteVulns, by, note string) error {
	if err := m.Store.ReleaseVulnBlock(v.Block.ID, by, note); err != nil {
		return err
	}
	if v.Block.Open() {
		if err := m.Apply(); err != nil {
			return err
		}
	} else if err := m.resume(ctx, v.Site.ID, v.Block.WasSuspended); err != nil {
		return fmt.Errorf("pornire site: %w", err)
	}
	state := "Site-ul e din nou publicat."
	if s, err := m.Store.Site(v.Site.ID); err == nil && s.Suspended {
		state = "Site-ul rămâne oprit din alt motiv."
	}
	m.tellSite(v.Site.ID, "✅ "+v.Site.Domain+": blocarea pentru vulnerabilități s-a încheiat", fmt.Sprintf("De: %s\nMotiv: %s\n\n%s", by, note, state), "/vulns", true)
	return nil
}

// AcceptVulns stops reporting a component's vulnerabilities known now.
func (m *Manager) AcceptVulns(id int64, component, by, note string) error {
	v, err := m.VulnsOf(id)
	if err != nil {
		return err
	}
	for _, f := range v.Open {
		if f.Key() != component {
			continue
		}
		if v.Block != nil && f.Vulns[0].Takeover {
			return errors.New("site-ul e blocat din cauza acestei componente: folosește „Deblochează fără remediere”")
		}
		for _, x := range f.Vulns {
			if err := m.Store.AcceptVuln(store.VulnAccept{SiteID: id, Component: component, Vuln: x.ID, By: by, Note: note}); err != nil {
				return err
			}
		}
		return nil
	}
	return store.ErrNotFound
}

// --- messages ---

// VulnAdvice says what to do about a finding.
func VulnAdvice(f vulnscan.Finding) string {
	to := "la " + f.Target + " sau mai nou"
	if f.Target == "" {
		switch f.Eco {
		case vulnscan.EcoRuntime:
			return "Alege o versiune mai nouă."
		case vulnscan.EcoPlugin, vulnscan.EcoTheme:
			return "Nu există încă o versiune reparată: șterge-l sau înlocuiește-l."
		}
		return "Nu există încă o versiune reparată: înlocuiește componenta sau urmărește actualizările."
	}
	s := ""
	switch f.Eco {
	case vulnscan.EcoWP:
		s = "Actualizează WordPress " + to + "."
	case vulnscan.EcoPlugin:
		s = "Actualizează pluginul " + to + "."
	case vulnscan.EcoTheme:
		s = "Actualizează tema " + to + "."
	case vulnscan.EcoRuntime:
		if f.Name == "nodejs" {
			return "Versiunea se alege la crearea site-ului: fă un site nou cu Node.js " + f.Target + " și mută aplicația."
		}
		return "Treci la " + f.Title + " " + f.Target + " din pagina site-ului."
	case vulnscan.EcoPHP:
		if s = "Actualizează " + f.Title + " " + to + "."; !f.App {
			s = "composer require " + f.Name + ":^" + f.Target
		}
	case vulnscan.EcoNPM:
		s = "npm install " + f.Name + "@" + f.Target
	case vulnscan.EcoPyPI:
		s = "Pune " + f.Name + "==" + f.Target + " în requirements.txt."
	case vulnscan.EcoCrates:
		s = "cargo update -p " + f.Name + " --precise " + f.Target
	}
	if f.NoFix {
		s += " O parte din probleme nu au încă o versiune reparată."
	}
	return s
}

// VulnSeverity is a severity in words.
func VulnSeverity(s string) string {
	switch s {
	case vulnscan.Critical:
		return "critică"
	case vulnscan.High:
		return "ridicată"
	case vulnscan.Medium:
		return "medie"
	}
	return "scăzută"
}

type vulnNews struct {
	SiteVulns
	paused bool
	fresh  int // vulnerabilities nobody was told about
	remind bool
}

// open: blocked, but people still get in.
func (n vulnNews) open() bool { return n.Block != nil && n.Block.Open() }

func (n vulnNews) changed() bool { return n.paused || n.fresh > 0 || n.remind }

// markVulnNews finds what people were not told yet and records it as told.
// Low ones are only shown in the panel; medium ones are not repeated.
func (m *Manager) markVulnNews(n *vulnNews, now time.Time) error {
	scans, err := m.Store.VulnScans()
	if err != nil {
		return err
	}
	sc := scans[n.Site.ID]
	var keys []string
	urgent := false
	for _, f := range n.Open {
		for _, v := range f.Vulns {
			if vulnscan.Rank(v.Severity) < vulnscan.Rank(vulnscan.Medium) {
				continue
			}
			urgent = urgent || vulnscan.Rank(v.Severity) >= vulnscan.Rank(vulnscan.High)
			k := f.Key() + "|" + v.ID
			keys = append(keys, k)
			if !sc.Notified[k] {
				n.fresh++
			}
		}
	}
	n.remind = n.fresh == 0 && urgent && now.Sub(sc.NotifiedAt) > vulnRemind-time.Hour
	// The last night before the site stops.
	if b := n.Block; b != nil && b.Open() && b.OpenUntil.Sub(now) < 36*time.Hour && now.Sub(sc.NotifiedAt) > 12*time.Hour {
		n.remind = true
	}
	at := sc.NotifiedAt
	if n.changed() {
		at = now
	}
	return m.Store.SetVulnNotified(n.Site.ID, keys, at)
}

// text lists the site's problems, the worst first.
func (n vulnNews) text(limit int) string {
	var b strings.Builder
	left := 0
	for _, f := range n.Open {
		if vulnscan.Rank(f.Severity()) < vulnscan.Rank(vulnscan.Medium) {
			continue
		}
		if limit == 0 {
			left++
			continue
		}
		limit--
		mark := map[string]string{vulnscan.Critical: "🔴", vulnscan.High: "🟠"}[f.Severity()]
		if mark == "" {
			mark = "🟡"
		}
		fmt.Fprintf(&b, "%s %s %s → ", mark, f.Title, f.Version)
		if f.Target != "" {
			b.WriteString(f.Target)
		} else {
			b.WriteString("fără versiune reparată")
		}
		fmt.Fprintf(&b, " (gravitate %s, %s", VulnSeverity(f.Severity()), f.Vulns[0].ID)
		if k := len(f.Vulns) - 1; k > 0 {
			fmt.Fprintf(&b, " și încă %d", k)
		}
		b.WriteString(")\n   " + VulnAdvice(f) + "\n")
	}
	if left > 0 {
		fmt.Fprintf(&b, "… și încă %d componente\n", left)
	}
	return b.String()
}

const vulnPausedText = "Site-ul a fost OPRIT: prin această problemă oricine din Internet îl poate prelua, iar de acolo poate ataca serverul. Rămâne oprit până când problema e rezolvată și confirmată din panel."

func vulnNotice(l []vulnNews, url string) (subject, body string) {
	if len(l) == 0 {
		return "", ""
	}
	var b strings.Builder
	paused := 0
	for _, n := range l {
		b.WriteString(n.Site.Domain + "\n")
		if n.paused {
			paused++
			if n.open() {
				fmt.Fprintf(&b, "⛔ Închis pentru boți și scripturi; se oprește de tot la %s\n", vulnDate(n.Block.OpenUntil))
			} else {
				b.WriteString("⛔ Oprit până la remediere\n")
			}
		} else if n.open() {
			fmt.Fprintf(&b, "⏳ Se oprește la %s dacă nu e remediat\n", vulnDate(n.Block.OpenUntil))
		}
		b.WriteString(n.text(5) + "\n")
	}
	b.WriteString("Detalii: " + url + "/vulns")
	switch {
	case paused == 1 && len(l) == 1:
		subject = "⛔ " + l[0].Site.Domain + " blocat: vulnerabilitate critică"
	case paused > 0:
		subject = fmt.Sprintf("⛔ Vulnerabilități pe %d site-uri, %d blocate", len(l), paused)
	case len(l) == 1:
		subject = "⚠️ Vulnerabilități pe " + l[0].Site.Domain
	default:
		subject = fmt.Sprintf("⚠️ Vulnerabilități pe %d site-uri", len(l))
	}
	return subject, b.String()
}

func (m *Manager) tellOwners(n vulnNews) {
	sub, intro := "⚠️ Vulnerabilități pe "+n.Site.Domain, "Site-ul tău folosește componente cu probleme de securitate cunoscute. Actualizează-le cât mai repede."
	const after = "\n\nDupă remediere intră în panel → Vulnerabilități și apasă „Am remediat, verifică”."
	switch {
	case n.open() && n.paused:
		sub, intro = "⛔ "+n.Site.Domain+": vulnerabilitate critică, de rezolvat până la "+vulnDate(n.Block.OpenUntil), vulnOpenText(n.Block.OpenUntil)+after
	case n.open():
		sub, intro = "⏳ "+n.Site.Domain+" se oprește la "+vulnDate(n.Block.OpenUntil)+" dacă nu e actualizat", vulnOpenText(n.Block.OpenUntil)+after
	case n.paused:
		sub, intro = "⛔ "+n.Site.Domain+" a fost oprit: vulnerabilitate critică", vulnPausedText+after
	}
	m.tellSite(n.Site.ID, sub, intro+"\n\nComponentă: versiunea curentă → versiunea necesară\n\n"+n.text(30), "/vulns", false)
}

// TellOwners notifies the owners of a site, with a link to a page of the panel.
func (m *Manager) TellOwners(id int64, subject, body, page string) {
	m.tellSite(id, subject, body, page, false)
}

// tellSite notifies a site's owners, and the admin too if asked.
func (m *Manager) tellSite(id int64, subject, body, page string, admin bool) {
	if admin && m.Notify != nil {
		m.Notify(subject, body)
	}
	if m.NotifyUser == nil {
		return
	}
	owners, err := m.Store.SiteOwners(id)
	if err != nil {
		log.Printf("notificare proprietari: %v", err)
		return
	}
	for _, u := range owners {
		m.NotifyUser(u, subject, body+"\n\n"+m.PanelURL+page)
	}
}
