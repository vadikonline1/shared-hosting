package web

import (
	"encoding/csv"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/outmail"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

const mailLogRows = 50

// mailScore shows an rspamd score ("" = not scanned) and how bad it is.
func mailScore(v *float64) map[string]any {
	if v == nil {
		return nil
	}
	return map[string]any{"Text": strconv.FormatFloat(*v, 'f', 1, 64), "Spam": *v >= outmail.SpamScore}
}

type option struct{ Value, Label string }

var mailPeriods = []struct {
	option
	d time.Duration
}{
	{option{"1h", "ultima oră"}, time.Hour},
	{option{"24h", "ultimele 24 de ore"}, 24 * time.Hour},
	{option{"7d", "ultimele 7 zile"}, 7 * 24 * time.Hour},
	{option{"all", "tot jurnalul"}, 0},
}

var mailStatuses = []option{
	{"", "toate"}, {"sent", "livrate"}, {"failed", "nelivrate"}, {"deferred", "se reîncearcă"}, {"queued", "în coadă"},
	{"held", "reținute"}, {"deleted", "șterse"}, {"spam", "conținut de spam"}, {"limit", "peste limita căsuței"},
}

// mailLog renders the journal of the whole server, or of one site (site
// owners see only what belongs to their site).
func (s *Server) mailLog(w http.ResponseWriter, r *http.Request, site *store.Site) {
	q := r.URL.Query()
	f := store.MailFilter{Status: q.Get("status"), Search: truncate(strings.TrimSpace(q.Get("q")), 200), MinSpam: outmail.SpamScore}
	base := "/maillog"
	if site != nil {
		f.SiteID, base = site.ID, fmt.Sprintf("/sites/%d/maillog", site.ID)
	}
	f.Key = q.Get("key")
	known := false
	for _, o := range mailStatuses {
		known = known || o.Value == f.Status
	}
	if !known {
		f.Status = ""
	}
	period := "24h"
	for _, p := range mailPeriods {
		if p.Value == q.Get("period") {
			period = p.Value
		}
	}
	for _, p := range mailPeriods {
		if p.Value == period && p.d > 0 {
			f.Since = timeNow().Add(-p.d)
		}
	}
	if q.Get("format") == "csv" {
		s.mailLogCSV(w, f)
		return
	}
	page, _ := strconv.Atoi(q.Get("page"))
	page = min(max(page, 1), 10000)
	f.Limit, f.Offset = mailLogRows+1, (page-1)*mailLogRows
	list, err := s.Store.OutMessages(f)
	var totals store.MailTotals
	var senders []store.MailSender
	if err == nil {
		totals, err = s.Store.MailTotals(f)
	}
	if err == nil {
		sf := f
		sf.Limit = 10
		senders, err = s.Store.MailSenders(sf)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	link := func(set map[string]string) string {
		v := url.Values{}
		for k, x := range map[string]string{"q": f.Search, "status": f.Status, "period": period, "key": f.Key} {
			if x != "" {
				v.Set(k, x)
			}
		}
		for k, x := range set {
			v.Set(k, x)
		}
		return base + "?" + v.Encode()
	}
	data := map[string]any{"On": s.Sites.MailLogOn(), "Site": site, "Base": base, "F": f, "Period": period, "Periods": mailPeriods,
		"Statuses": mailStatuses, "Totals": totals, "Senders": senders, "Page": page, "Filtered": f.Search != "" || f.Status != "" || f.Key != "",
		"CSV": link(map[string]string{"format": "csv"}), "Keep": s.Sites.MailLogKeep()}
	if f.Key != "" {
		data["KeyName"] = store.SenderName(f.Key, "")
		for _, x := range senders {
			data["KeyName"] = x.Name()
		}
	}
	if len(list) > mailLogRows {
		list = list[:mailLogRows]
		data["Next"] = link(map[string]string{"page": strconv.Itoa(page + 1)})
	}
	if page > 1 {
		data["Prev"] = link(map[string]string{"page": strconv.Itoa(page - 1)})
	}
	data["List"] = list
	if site == nil {
		alerts, err := s.Store.MailAlerts(true, 100)
		if err != nil {
			log.Printf("alerte e-mail: %v", err)
		}
		history, _ := s.Store.MailAlerts(false, 20)
		data["Alerts"], data["History"] = alerts, history
		data["Quarantined"], _ = s.Store.QuarantinedSites()
		data["Days"], data["Auto"] = sites.MailLogDays, s.Sites.MailLogAuto()
	}
	s.render(w, r, "maillog", "Jurnal e-mail", data, "", "")
}

// csvCell keeps a spreadsheet from running a cell as a formula: subjects and
// addresses are written by whoever sent the mail.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (s *Server) mailLogCSV(w http.ResponseWriter, f store.MailFilter) {
	f.Limit = 20000
	list, err := s.Store.OutMessages(f)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="jurnal-email-`+timeNow().Format("2006-01-02-1504")+`.csv"`)
	c := csv.NewWriter(w)
	_ = c.Write([]string{"data", "trimis de", "expeditor", "from", "primul destinatar", "destinatari", "livrate", "nelivrate", "subiect", "stare", "scor spam", "script", "id"})
	for _, m := range list {
		score := ""
		if m.Score != nil {
			score = strconv.FormatFloat(*m.Score, 'f', 1, 64)
		}
		row := []string{m.At.Format("2006-01-02 15:04:05"), store.SenderName(m.Key, m.Domain), m.Sender, m.HFrom, m.FirstRcpt,
			strconv.Itoa(m.NRcpt), strconv.Itoa(m.NSent), strconv.Itoa(m.NFailed), m.Subject, m.Status}
		row = append(row, m.Script, m.EximID)
		for i := range row {
			row[i] = csvCell(row[i])
		}
		row = append(row[:10], append([]string{score}, row[10:]...)...)
		_ = c.Write(row)
	}
	c.Flush()
}

func (s *Server) mailLogPage(w http.ResponseWriter, r *http.Request) { s.mailLog(w, r, nil) }

func (s *Server) siteMailLog(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.siteFromPath(w, r); ok {
		s.mailLog(w, r, site)
	}
}

func (s *Server) mailLogOne(w http.ResponseWriter, r *http.Request, site *store.Site) {
	id, err := idParam(r, "msg")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	m, rcpts, err := s.Store.OutMessage(id)
	if errors.Is(err, store.ErrNotFound) || err == nil && site != nil && m.SiteID != site.ID {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	base := "/maillog"
	if site != nil {
		base = fmt.Sprintf("/sites/%d/maillog", site.ID)
	}
	s.render(w, r, "maillog", "Jurnal e-mail", map[string]any{"Message": m, "Name": store.SenderName(m.Key, m.Domain), "Rcpts": rcpts, "Base": base, "Site": site}, "", "")
}

func (s *Server) mailLogMessage(w http.ResponseWriter, r *http.Request) { s.mailLogOne(w, r, nil) }

func (s *Server) siteMailLogMessage(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.siteFromPath(w, r); ok {
		s.mailLogOne(w, r, site)
	}
}

func (s *Server) mailLogSettings(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.FormValue("days"))
	back(w, r, "/maillog", s.Sites.SetMailLog(days, r.FormValue("auto") == "1"), "Setările jurnalului au fost salvate")
}

// mailAlertClose: the admin checked the sender; what it sent until now is
// not judged again.
func (s *Server) mailAlertClose(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "alert")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	err = s.Store.CloseMailAlert(id, user(r).Name)
	if errors.Is(err, store.ErrNotFound) {
		err = errors.New("alerta e deja închisă")
	}
	back(w, r, "/maillog", err, "Alerta a fost închisă. Expeditorul e urmărit în continuare, de acum înainte.")
}
