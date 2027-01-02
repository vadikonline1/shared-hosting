package sites

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/av"
	"github.com/vadikonline1/shared-hosting/internal/outmail"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Server-wide defaults for the mail the sites send (Settings; 0 = no limit).
const (
	SettingOutHour  = "outmail_hour"
	SettingOutDay   = "outmail_day"
	SettingOutRcpt  = "outmail_rcpt"
	SettingOutTrans = "outmail_trans_day"
)

// DefaultOutLimits apply until the admin saves other values.
var DefaultOutLimits = outmail.Limits{PerHour: 200, PerDay: 1000, MaxRcpt: 50, TransDay: 5000}

// OutDefaults are the server-wide limits.
func (m *Manager) OutDefaults() outmail.Limits {
	get := func(key string, def int) int {
		if v, err := strconv.Atoi(m.Store.Setting(key)); err == nil && v >= 0 {
			return v
		}
		return def
	}
	d := DefaultOutLimits
	return outmail.Limits{
		PerHour: get(SettingOutHour, d.PerHour), PerDay: get(SettingOutDay, d.PerDay),
		MaxRcpt: get(SettingOutRcpt, d.MaxRcpt), TransDay: get(SettingOutTrans, d.TransDay),
	}
}

// SetOutDefaults saves the server-wide limits.
func (m *Manager) SetOutDefaults(l outmail.Limits) error {
	for _, kv := range []struct {
		k string
		v int
	}{{SettingOutHour, l.PerHour}, {SettingOutDay, l.PerDay}, {SettingOutRcpt, l.MaxRcpt}, {SettingOutTrans, l.TransDay}} {
		if kv.v < 0 || kv.v > 1_000_000 {
			return errors.New("limitele sunt între 0 (nelimitat) și 1000000")
		}
		if err := m.Store.SetSetting(kv.k, strconv.Itoa(kv.v)); err != nil {
			return err
		}
	}
	return m.WriteOutmail()
}

// OutLimits are a site's effective limits.
func (m *Manager) OutLimits(p store.OutPolicy) outmail.Limits {
	d := m.OutDefaults()
	pick := func(v, def int) int {
		if v < 0 {
			return def
		}
		return v
	}
	return outmail.Limits{PerHour: pick(p.PerHour, d.PerHour), PerDay: pick(p.PerDay, d.PerDay),
		MaxRcpt: pick(p.MaxRcpt, d.MaxRcpt), TransDay: pick(p.TransDay, d.TransDay)}
}

// SetOutPolicy saves a site's own limits and transactional senders.
func (m *Manager) SetOutPolicy(p store.OutPolicy) error {
	for _, v := range []int{p.PerHour, p.PerDay, p.MaxRcpt, p.TransDay} {
		if v < -1 || v > 1_000_000 {
			return errors.New("limitele sunt între 0 (nelimitat) și 1000000, sau goale pentru valoarea serverului")
		}
	}
	senders, err := outmail.ParseSenders(p.TransSenders)
	if err != nil {
		return err
	}
	p.TransSenders = strings.Join(senders, ",")
	if err := m.Store.SetOutPolicy(p); err != nil {
		return err
	}
	return m.WriteOutmail()
}

// OutmailOn reports whether the limits are in force (mail server installed).
func (m *Manager) OutmailOn() bool { return m.Mail != nil }

// SettingNoAuth is "all" when sites may write to anyone without a login.
const SettingNoAuth = "out_noauth"

// NoAuthOnlyAdmin reports whether mail sent without a login (PHP mail(),
// cron, SMTP on 127.0.0.1) goes only to the administrator.
func (m *Manager) NoAuthOnlyAdmin() bool { return m.Store.Setting(SettingNoAuth) != "all" }

// SetNoAuthOnlyAdmin changes that.
func (m *Manager) SetNoAuthOnlyAdmin(on bool) error {
	v := "all"
	if on {
		v = ""
	}
	if err := m.Store.SetSetting(SettingNoAuth, v); err != nil {
		return err
	}
	return m.writeNoAuth()
}

func (m *Manager) writeNoAuth() error {
	if m.Mail == nil {
		return nil
	}
	// First the login: from then on the panel needs it.
	if err := m.Mail.PanelKey(); err != nil {
		return err
	}
	return outmail.WriteNoAuth(m.Mail.Path, m.AdminMail, !m.NoAuthOnlyAdmin())
}

// tellNoAuth says, at most once a day for a site, that its mail is refused.
func (m *Manager) tellNoAuth(siteID int64, user string) {
	const how = "Fără autentificare se poate scrie doar administratorului, ca un script străin să nu poată trimite spam.\n\n"
	site, err := m.Store.Site(siteID)
	if siteID == 0 || err != nil {
		if m.Notify != nil {
			m.Notify("⚠️ E-mail refuzat: trimis fără autentificare", "Un program de pe server ("+user+") a încercat să trimită e-mail fără autentificare. Mesajul nu a plecat. "+how+"Detalii în panel: Jurnal e-mail.")
		}
		return
	}
	m.tellSite(siteID, "⚠️ "+site.Domain+": e-mail refuzat, trimis fără autentificare",
		"Codul site-ului (formular, PHP mail() sau cron) a încercat să trimită e-mail fără autentificare. Mesajul nu a plecat. "+how+
			"Dacă e un mesaj al tău:\n1. Creează o căsuță în tabul E-mail (poate fi una care doar trimite).\n"+
			"2. În aplicație, de exemplu într-un plugin SMTP pentru WordPress, pune: server 127.0.0.1, port 587, fără criptare, autentificare cu adresa și parola căsuței, expeditor aceeași adresă.\n\n"+
			"Dacă nu știi de unde vine, site-ul poate fi compromis: verifică fișierele modificate recent.", fmt.Sprintf("/sites/%d#mail", siteID), true)
}

// WriteOutmail writes the limits file Exim reads for every message.
func (m *Manager) WriteOutmail() error {
	if m.Mail == nil {
		return nil
	}
	if err := m.writeNoAuth(); err != nil {
		return err
	}
	all, err := m.Store.Sites()
	if err != nil {
		return err
	}
	pols, err := m.Store.OutPolicies()
	if err != nil {
		return err
	}
	q, err := m.Store.QuarantinedSites()
	if err != nil {
		return err
	}
	var entries []outmail.Entry
	for _, s := range all {
		p, ok := pols[s.ID]
		if !ok {
			p = store.DefaultOutPolicy(s.ID)
		}
		var senders []string
		if p.TransSenders != "" {
			senders = strings.Split(p.TransSenders, ",")
		}
		entries = append(entries, outmail.Entry{Slug: s.Slug, User: m.siteUser(&s), Domain: s.Domain, Gen: p.Gen,
			Quarantined: q[s.ID], Limits: m.OutLimits(p), TransSenders: senders})
	}
	return outmail.Write(m.Mail.Path, entries)
}

func (m *Manager) writeOutmailLogged() {
	if err := m.WriteOutmail(); err != nil {
		log.Printf("limite e-mail site-uri: %v", err)
	}
}

// HoldReason explains an X-HPanel-Hold value in plain words.
func HoldReason(hold string) string {
	kind, rest, _ := strings.Cut(hold, " ")
	switch kind {
	case "spam":
		return "conținut spam (rspamd, " + rest + ")"
	case "limita-ora":
		return "limita pe oră depășită (" + rest + ")"
	case "limita-zi":
		return "limita pe zi depășită (" + rest + ")"
	case "limita-tranzactionale":
		return "limita zilnică pentru e-mailurile tranzacționale depășită (" + rest + ")"
	case "destinatari":
		return "prea mulți destinatari: " + rest
	case "carantina":
		return "reținut: site-ul e în carantină"
	case "limita-casuta":
		return "limita pe oră a căsuței depășită (300 de destinatari)"
	case store.HoldNoAuth:
		return "trimis fără autentificare; așa se poate scrie doar administratorului"
	case "manual":
		if rest != "" {
			return "pus în carantină de administrator " + rest
		}
		return "pus în carantină de administrator"
	}
	return hold
}

// QuarantineLoop looks in the mail queue for mail that Exim held because a
// site went over its limits or sent spam, and puts that site in quarantine.
func (m *Manager) QuarantineLoop(ctx context.Context, every time.Duration) {
	if !m.OutQueue.On() {
		return
	}
	for {
		m.CheckQuarantine(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// CheckQuarantine runs one pass of QuarantineLoop.
func (m *Manager) CheckQuarantine(ctx context.Context) {
	held, err := m.OutQueue.Frozen(ctx)
	if err != nil {
		log.Printf("carantină: coada de e-mail: %v", err)
		return
	}
	type hit struct {
		reasons map[string]int
		n       int
		sample  []string
	}
	bySite := map[string]*hit{}
	for _, h := range held {
		if h.Site == "" || h.Hold == "" || h.HoldKind() == "carantina" {
			continue
		}
		x := bySite[h.Site]
		if x == nil {
			x = &hit{reasons: map[string]int{}}
			bySite[h.Site] = x
		}
		x.n++
		x.reasons[HoldReason(h.Hold)]++
		if len(x.sample) < 5 {
			x.sample = append(x.sample, fmt.Sprintf("%s → %s: %s", h.HFrom, strings.Join(h.To, ", "), h.Subject))
		}
	}
	if len(bySite) == 0 {
		return
	}
	q, _ := m.Store.QuarantinedSites()
	all, _ := m.Store.Sites()
	for _, s := range all {
		x := bySite[s.Slug]
		if x == nil || q[s.ID] {
			continue
		}
		var reasons []string
		for r := range x.reasons {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		details := fmt.Sprintf("%d mesaje reținute. Exemple:\n%s", x.n, strings.Join(x.sample, "\n"))
		if _, err := m.QuarantineSite(ctx, s.ID, strings.Join(reasons, "; "), details); err != nil {
			log.Printf("carantină %s: %v", s.Domain, err)
		}
	}
}

// QuarantineSite stops a site, holds all the mail it sends, scans its files
// and notifies the admin. It returns the quarantine id.
func (m *Manager) QuarantineSite(ctx context.Context, siteID int64, reason, details string) (int64, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return 0, err
	}
	id, err := m.Store.AddQuarantine(site.ID, reason, details, m.stoppedByHand(site))
	if err != nil {
		return 0, err
	}
	// Mail first: whatever the site still sends from now on is held.
	m.writeOutmailLogged()
	if !site.Suspended {
		if err := m.suspend(ctx, site.ID, true); err != nil {
			log.Printf("carantină %s: oprire site: %v", site.Domain, err)
		}
	}
	log.Printf("carantină: %s (%s)", site.Domain, reason)
	go func() {
		scan := m.ScanSite(context.Background(), site)
		if err := m.Store.SetQuarantineScan(id, scan); err != nil {
			log.Printf("carantină %s: %v", site.Domain, err)
		}
		if m.Notify != nil {
			m.Notify("⛔ Site în carantină: "+site.Domain,
				fmt.Sprintf("Site-ul %s a fost oprit și e-mailurile lui sunt reținute.\n\nMotiv: %s\n\n%s\n\nVerificare fișiere:\n%s\n\nRevizuiește și eliberează din panel: Carantină e-mail.",
					site.Domain, reason, details, scan))
		}
	}()
	return id, nil
}

// ReleaseAction says what happens to the mail held for a released site.
type ReleaseAction string

const (
	ReleaseDeliver ReleaseAction = "deliver" // send the held mail
	ReleaseDelete  ReleaseAction = "delete"  // delete it
)

// ReleaseQuarantine ends a quarantine: the site starts again (unless it was
// stopped before), its rate counters start from zero and the held mail is
// delivered or deleted.
func (m *Manager) ReleaseQuarantine(ctx context.Context, qid int64, by, note string, action ReleaseAction) (int, error) {
	q, err := m.Store.Quarantine(qid)
	if err != nil {
		return 0, err
	}
	if !q.Active() {
		return 0, errors.New("carantina a fost deja ridicată")
	}
	if action != ReleaseDeliver && action != ReleaseDelete {
		return 0, errors.New("alege ce se întâmplă cu e-mailurile reținute")
	}
	site, err := m.Store.Site(q.SiteID)
	if err != nil {
		return 0, err
	}
	// The mail first: what stays held would put the site back in quarantine.
	n := 0
	if m.OutQueue.On() {
		for { // Frozen lists a part of a very long queue
			held, err := m.OutQueue.Frozen(ctx)
			if err != nil {
				return n, err
			}
			var ids []string
			for _, h := range held {
				if h.Site == site.Slug {
					ids = append(ids, h.ID)
				}
			}
			if len(ids) == 0 {
				break
			}
			if action == ReleaseDeliver {
				err = m.OutQueue.Deliver(ctx, ids...)
			} else {
				err = m.OutQueue.Remove(ctx, ids...)
			}
			if err != nil {
				return n, fmt.Errorf("carantina rămâne: %w", err)
			}
			n += len(ids)
		}
	}
	if err := m.Store.ReleaseQuarantine(qid, by, note); err != nil {
		return n, err
	}
	if err := m.Store.BumpOutGen(site.ID); err != nil {
		return 0, err
	}
	if alerts, err := m.Store.MailAlerts(true, 10000); err == nil {
		for _, a := range alerts {
			if a.Key == store.SiteSender(site.ID) {
				_ = m.Store.CloseMailAlert(a.ID, by)
			}
		}
	}
	m.writeOutmailLogged()
	if err := m.resume(ctx, site.ID, q.WasSuspended); err != nil {
		return n, fmt.Errorf("pornire site: %w", err)
	}
	return n, nil
}

// HeldMail lists the frozen messages of one site (all sites if slug is "").
func (m *Manager) HeldMail(ctx context.Context, slug string) ([]outmail.Held, error) {
	if !m.OutQueue.On() {
		return nil, nil
	}
	all, err := m.OutQueue.Frozen(ctx)
	if err != nil {
		return nil, err
	}
	var out []outmail.Held
	for _, h := range all {
		if h.Site != "" && (slug == "" || h.Site == slug) {
			out = append(out, h)
		}
	}
	return out, nil
}

// ScanSite checks a quarantined site's files: ClamAV (when installed) and
// the PHP files changed in the last 3 days, where spam scripts usually are.
func (m *Manager) ScanSite(ctx context.Context, site *store.Site) string {
	root := m.OLS.SiteRoot(site.Domain)
	const maxFiles, maxSize = 50000, 25 << 20
	since := time.Now().Add(-72 * time.Hour)
	var recent, infected, errs []string
	files, scanned := 0, 0
	stop := errors.New("stop")
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() {
			if n := d.Name(); n == "backup" || n == ".git" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		files++
		if files > maxFiles {
			return stop
		}
		rel, _ := filepath.Rel(root, p)
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(p)); (ext == ".php" || ext == ".phtml" || ext == ".pl" || ext == ".py" || ext == ".sh") && info.ModTime().After(since) {
			recent = append(recent, info.ModTime().Format("2006-01-02 15:04")+"  "+rel)
		}
		if !m.AV.On() || info.Size() > maxSize {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		err = m.AV.Scan(ctx, rel, f)
		f.Close()
		scanned++
		var inf *av.Infected
		switch {
		case err == nil:
		case errors.As(err, &inf):
			infected = append(infected, rel+": "+inf.Signature)
		default:
			if len(errs) < 3 {
				errs = append(errs, rel+": "+err.Error())
			}
		}
		return nil
	})
	var b strings.Builder
	if m.Malware.On() {
		if err := m.MalwareScan(site.ID, true); err != nil {
			fmt.Fprintf(&b, "Linux Malware Detect: scanarea nu a pornit: %v\n", err)
		} else {
			b.WriteString("Linux Malware Detect: scanare completă pornită; fișierele găsite trec în carantină și apar în pagina Antivirus.\n")
		}
	}
	if m.AV.On() {
		fmt.Fprintf(&b, "ClamAV: %d fișiere scanate, %d infectate.\n", scanned, len(infected))
		for _, i := range infected {
			b.WriteString("  ⚠ " + i + "\n")
		}
		for _, e := range errs {
			b.WriteString("  eroare: " + e + "\n")
		}
	} else {
		b.WriteString("ClamAV nu e instalat: fișierele nu au fost scanate antivirus.\n")
	}
	if files > maxFiles {
		fmt.Fprintf(&b, "Verificarea s-a oprit după %d fișiere.\n", maxFiles)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(recent)))
	if len(recent) == 0 {
		b.WriteString("Niciun script (PHP, Perl, Python, shell) modificat în ultimele 3 zile.")
	} else {
		fmt.Fprintf(&b, "Scripturi modificate în ultimele 3 zile (%d):\n", len(recent))
		for i, r := range recent {
			if i == 30 {
				fmt.Fprintf(&b, "  … și încă %d\n", len(recent)-30)
				break
			}
			b.WriteString("  " + r + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
