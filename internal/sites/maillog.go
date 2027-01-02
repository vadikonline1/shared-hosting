package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/outmail"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Settings of the mail journal.
const (
	SettingMailLogDays = "maillog_days"
	SettingMailLogAuto = "maillog_auto" // "off": spam found by the analysis only alerts
	settingMailLogPos  = "maillog_pos"
	settingMailLogFrom = "maillog_since" // mail before the first run is not judged
)

// MailLogDays are the choices for how long the journal is kept.
var MailLogDays = []int{7, 14, 30, 60, 90}

const (
	mailLogDefaultDays = 30
	mailLogMax         = 500_000 // messages
	alertCalm          = 6 * time.Hour
)

// MailLogKeep is how many days the journal is kept.
func (m *Manager) MailLogKeep() int {
	if n, err := strconv.Atoi(m.Store.Setting(SettingMailLogDays)); err == nil && n > 0 {
		return n
	}
	return mailLogDefaultDays
}

// MailLogAuto reports whether a site found sending spam is stopped.
func (m *Manager) MailLogAuto() bool { return m.Store.Setting(SettingMailLogAuto) != "off" }

// SetMailLog saves the journal's settings.
func (m *Manager) SetMailLog(days int, auto bool) error {
	ok := false
	for _, d := range MailLogDays {
		ok = ok || d == days
	}
	if !ok {
		return errors.New("alege cât se păstrează jurnalul")
	}
	v := "on"
	if !auto {
		v = "off"
	}
	if err := m.Store.SetSetting(SettingMailLogDays, strconv.Itoa(days)); err != nil {
		return err
	}
	return m.Store.SetSetting(SettingMailLogAuto, v)
}

// MailLogOn reports whether the journal can be filled: mail server installed
// and its log known.
func (m *Manager) MailLogOn() bool { return m.Mail != nil && m.EximLog != "" }

// MailLogLoop fills the journal of sent mail from Exim's log and looks for
// senders that behave like spam.
func (m *Manager) MailLogLoop(ctx context.Context) {
	if !m.MailLogOn() {
		return
	}
	r := &outmail.LogReader{Path: m.EximLog}
	defer r.Close()
	_ = json.Unmarshal([]byte(m.Store.Setting(settingMailLogPos)), &r.Pos)
	if m.Store.Setting(settingMailLogFrom) == "" {
		_ = m.Store.SetSetting(settingMailLogFrom, strconv.FormatInt(time.Now().Unix(), 10))
	}
	var checked, pruned time.Time
	lastErr := ""
	for {
		if err := m.ReadMailLog(ctx, r); err != nil {
			if err.Error() != lastErr && !errors.Is(err, os.ErrNotExist) {
				log.Printf("jurnal e-mail: %v", err)
			}
			lastErr = err.Error()
		} else {
			lastErr = ""
		}
		now := time.Now()
		if now.Sub(checked) >= time.Minute {
			// Overlap, so nothing written meanwhile is missed.
			m.CheckMailSenders(ctx, checked.Add(-5*time.Second))
			checked = now
		}
		if now.Sub(pruned) >= time.Hour {
			if err := m.Store.PruneMailLog(now.AddDate(0, 0, -m.MailLogKeep()), mailLogMax); err != nil {
				log.Printf("jurnal e-mail: %v", err)
			}
			pruned = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// ReadMailLog reads everything new from the log into the journal.
func (m *Manager) ReadMailLog(ctx context.Context, r *outmail.LogReader) error {
	for ctx.Err() == nil {
		old := r.Pos
		lines, more, err := r.Next()
		if err != nil {
			return err
		}
		if r.Pos != old {
			if err := m.recordMail(lines, r.Pos); err != nil {
				r.Close()
				r.Pos = old // read it again
				return err
			}
		}
		if !more {
			return nil
		}
	}
	return ctx.Err()
}

func (m *Manager) recordMail(lines []string, pos outmail.LogPos) error {
	var evs []outmail.LogEvent
	for _, l := range lines {
		if ev, ok := outmail.ParseLog(l); ok {
			evs = append(evs, ev)
		}
	}
	all, err := m.Store.Sites()
	if err != nil {
		return err
	}
	bySlug, byDomain := map[string]int64{}, map[string]int64{}
	for _, s := range all {
		bySlug[s.Slug], byDomain[s.Domain] = s.ID, s.ID
	}
	b, _ := json.Marshal(pos)
	oldest := time.Now().AddDate(0, 0, -m.MailLogKeep())
	refused := map[int64]string{}
	err = m.Store.MailLog(func(t *store.MailLogTx) error {
		for _, ev := range evs {
			if ev.At.Before(oldest) {
				continue
			}
			if ev.Kind == outmail.EvNoAuth {
				site, user := bySlug[ev.Site], ev.User
				if user == "" {
					user = "SMTP local"
				}
				first, err := t.RefusedNoAuth(site, user, ev.NRcpt, ev.At)
				if err != nil {
					return err
				}
				if first {
					refused[site] = user
				}
				continue
			}
			if err := recordEvent(t, ev, bySlug, byDomain); err != nil {
				return err
			}
		}
		return t.Setting(settingMailLogPos, string(b))
	})
	if err != nil {
		return err
	}
	for id, user := range refused {
		go m.tellNoAuth(id, user)
	}
	return nil
}

func recordEvent(t *store.MailLogTx, ev outmail.LogEvent, bySlug, byDomain map[string]int64) error {
	switch ev.Kind {
	case outmail.EvMeta:
		return t.Announce(store.OutMessage{EximID: ev.ID, At: ev.At, SiteID: bySlug[ev.Site], HFrom: ev.HFrom, Script: ev.Script, Cwd: ev.Cwd,
			Score: ev.Score, Trans: ev.Trans, Hold: ev.Hold, NRcpt: ev.NRcpt})
	case outmail.EvIn:
		site, hfrom, ok, err := t.Announced(ev.ID)
		if err != nil {
			return err
		}
		msg := store.OutMessage{EximID: ev.ID, At: ev.At, SiteID: site, Sender: ev.Sender, Subject: ev.Subject, Size: ev.Size}
		switch {
		case ev.Auth != "":
			_, d, _ := strings.Cut(ev.Auth, "@")
			msg.SiteID, msg.Source, msg.Key = byDomain[d], "mailbox", store.BoxSender(ev.Auth)
		case !ok:
			return nil // incoming mail
		case site != 0:
			msg.Source, msg.Key = "site", store.SiteSender(site)
		case ev.Sender == "":
			return t.Forget(ev.ID) // a bounce made by this server
		default:
			// Panel notifications, system mail, and sites that send with a
			// domain that is not theirs over local SMTP.
			name := ev.User
			if name == "" {
				_, name, _ = strings.Cut(ev.Sender, "@")
			}
			if name == "" {
				_, name, _ = strings.Cut(hfrom, "@")
			}
			msg.Source, msg.Key = "local", store.LocalSender(name)
		}
		return t.Accept(msg, ev.To)
	case outmail.EvSent:
		return t.Delivery(ev.ID, ev.Rcpt, "sent", ev.Detail, ev.At)
	case outmail.EvFailed:
		return t.Delivery(ev.ID, ev.Rcpt, "failed", ev.Detail, ev.At)
	case outmail.EvDefer:
		return t.Delivery(ev.ID, ev.Rcpt, "deferred", ev.Detail, ev.At)
	case outmail.EvRemoved, outmail.EvDone:
		return t.Finish(ev.ID, ev.Kind == outmail.EvRemoved, ev.At)
	case outmail.EvLimit:
		_, d, _ := strings.Cut(ev.Auth, "@")
		return t.Refused(ev.Auth, byDomain[d], ev.At)
	}
	return nil
}

// CheckMailSenders analyzes the senders active since t and those with an
// open alert. It opens, updates and closes alerts, and puts a site whose
// mail is clearly spam in quarantine.
func (m *Manager) CheckMailSenders(ctx context.Context, since time.Time) {
	now := time.Now()
	if day := now.Add(-24 * time.Hour); since.Before(day) {
		since = day
	}
	active, err := m.Store.MailActive(since)
	if err != nil {
		log.Printf("analiza e-mail: %v", err)
		return
	}
	alerts, err := m.Store.MailAlerts(true, 10000)
	if err != nil {
		log.Printf("analiza e-mail: %v", err)
		return
	}
	open := map[string]store.MailAlert{}
	for _, a := range alerts {
		open[a.Key] = a
		if _, ok := active[a.Key]; !ok {
			active[a.Key] = a.SiteID
		}
	}
	if len(active) == 0 {
		return
	}
	all, err := m.Store.Sites()
	if err != nil {
		return
	}
	domains, byID := map[string]bool{strings.ToLower(m.MailHost): true}, map[int64]string{}
	for _, s := range all {
		domains[s.Domain], byID[s.ID] = true, s.Domain
	}
	own := func(d string) bool {
		for ; d != ""; _, d, _ = strings.Cut(d, ".") {
			if domains[d] {
				return true
			}
		}
		return false
	}
	quarantined, _ := m.Store.QuarantinedSites()
	first, _ := strconv.ParseInt(m.Store.Setting(settingMailLogFrom), 10, 64)
	for key, siteID := range active {
		if ctx.Err() != nil {
			return
		}
		isSite := strings.HasPrefix(key, "site:")
		if isSite && quarantined[siteID] {
			continue // already stopped; judged again after the release
		}
		v, sample, err := m.judge(now, key, siteID, time.Unix(first, 0), own)
		if err != nil {
			log.Printf("analiza e-mail %s: %v", key, err)
			continue
		}
		a, had := open[key]
		if v.Level == "" {
			// Closed by itself only after a calm period, so a sender near
			// the threshold does not alert again and again.
			if had && now.Sub(a.UpdatedAt) > alertCalm {
				_ = m.Store.CloseMailAlert(a.ID, "")
			}
			continue
		}
		worse := !had || a.Level == outmail.LevelSuspect && v.Level == outmail.LevelSpam
		if !had {
			a = store.MailAlert{Key: key, SiteID: siteID}
		} else if !worse && a.Level == outmail.LevelSpam {
			v.Level = a.Level
		}
		a.Domain, a.Level, a.Points, a.Reasons = byID[siteID], v.Level, v.Points, v.Reasons
		if err := m.Store.SaveMailAlert(a); err != nil {
			log.Printf("analiza e-mail %s: %v", key, err)
			continue
		}
		if !worse {
			continue
		}
		log.Printf("analiza e-mail: %s: %s, %d puncte: %s", key, v.Level, v.Points, strings.Join(v.Reasons, "; "))
		if isSite && v.Level == outmail.LevelSpam && m.MailLogAuto() {
			// The quarantine sends its own notification.
			_, err := m.QuarantineSite(ctx, siteID, "trimite spam: "+strings.Join(v.Reasons, "; "), "Exemple:\n"+sample)
			if err == nil {
				continue
			}
			log.Printf("carantină %s: %v", a.Domain, err)
		}
		m.notifyMailAlert(a, sample)
	}
}

// judge analyzes one sender's last 24 hours, without what an admin already
// checked and what was sent before the journal existed.
func (m *Manager) judge(now time.Time, key string, siteID int64, first time.Time, own func(string) bool) (outmail.Verdict, string, error) {
	day := now.Add(-24 * time.Hour)
	from := day
	for _, t := range []time.Time{first, m.Store.MailReviewed(key, siteID)} {
		if t.After(from) {
			from = t
		}
	}
	list, rcpts, err := m.Store.SentBy(key, from)
	if err != nil {
		return outmail.Verdict{}, "", err
	}
	var mails []outmail.SentMail
	var sample []string
	for _, x := range list {
		s := outmail.SentMail{At: x.At, Subject: x.Subject, HFrom: x.HFrom, Score: x.Score, Trans: x.Trans, NRcpt: x.NRcpt}
		if x.Hold == store.HoldNoAuth {
			continue // refused, so it did no harm: not a reason to stop a site
		}
		if x.Status == "limit" {
			s.Limit, s.NRcpt = x.NRcpt, 0
		} else if len(sample) < 5 {
			sample = append(sample, fmt.Sprintf("%s → %s: %s", x.HFrom, x.FirstRcpt, x.Subject))
		}
		for _, r := range rcpts[x.ID] {
			s.Rcpts = append(s.Rcpts, outmail.SentRcpt{Addr: r.Addr, State: r.State, Detail: r.Detail})
		}
		mails = append(mails, s)
	}
	var base outmail.Baseline
	since, n, err := m.Store.MailHistory(key, now.AddDate(0, 0, -8), day)
	if err != nil {
		return outmail.Verdict{}, "", err
	}
	if !since.IsZero() {
		base.Days = day.Sub(since).Hours() / 24
		base.PerDay = float64(n) / max(base.Days, 1)
	}
	return outmail.Analyze(now, mails, base, own), strings.Join(sample, "\n"), nil
}

func (m *Manager) notifyMailAlert(a store.MailAlert, sample string) {
	if m.Notify == nil {
		return
	}
	title, advice := "⚠️ Trimitere suspectă de e-mail: ", "Verifică mesajele în panel: Jurnal e-mail."
	if a.Level == outmail.LevelSpam {
		title = "🚨 Se trimite spam de la: "
	}
	switch {
	case a.Box():
		advice += " Dacă nu le-a trimis titularul, parola căsuței e furată: schimb-o din pagina site-ului → E-mail."
	case a.SiteID != 0:
		advice += " Dacă sunt spam, pune site-ul în carantină din Carantină e-mail. Site-ul nu a fost oprit."
	}
	m.Notify(title+a.Name(), fmt.Sprintf("Motive:\n- %s\n\nExemple:\n%s\n\n%s", strings.Join(a.Reasons, "\n- "), sample, advice))
}
