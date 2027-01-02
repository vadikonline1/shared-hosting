package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/outmail"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// heldView is a held message with its reason in words.
type heldView struct {
	outmail.Held
	Reason string
}

type quarantineView struct {
	store.Quarantine
	Held []heldView
}

func heldViews(list []outmail.Held) []heldView {
	var out []heldView
	for _, h := range list {
		out = append(out, heldView{Held: h, Reason: sites.HoldReason(h.Hold)})
	}
	return out
}

func (s *Server) quarantinePage(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"On": s.Sites.OutmailOn(), "Defaults": s.Sites.OutDefaults(), "Builtin": sites.DefaultOutLimits,
		"NoAuth": s.Sites.NoAuthOnlyAdmin(), "AdminMail": s.Sites.AdminMail}
	all, err := s.Store.Quarantines(100)
	held, herr := s.Sites.HeldMail(r.Context(), "")
	if err == nil {
		err = herr
	}
	bySite := map[string][]outmail.Held{}
	for _, h := range held {
		bySite[h.Site] = append(bySite[h.Site], h)
	}
	slugs := map[int64]string{}
	list, _ := s.Store.Sites()
	for _, st := range list {
		slugs[st.ID] = st.Slug
	}
	var active []quarantineView
	var history []store.Quarantine
	inQ := map[string]bool{}
	for _, q := range all {
		if q.Active() {
			slug := slugs[q.SiteID]
			inQ[slug] = true
			active = append(active, quarantineView{Quarantine: q, Held: heldViews(bySite[slug])})
		} else {
			history = append(history, q)
		}
	}
	// Mail held for sites not (yet) in quarantine: the check runs every
	// 30 seconds, or the admin released the site and kept the mail.
	var other []outmail.Held
	for _, h := range held {
		if !inQ[h.Site] {
			other = append(other, h)
		}
	}
	data["Active"], data["History"], data["Other"], data["Sites"], data["Err"] = active, history, heldViews(other), list, err
	s.render(w, r, "quarantine", "Carantină e-mail", data, "", "")
}

func formLimit(r *http.Request, name string, empty int) (int, error) {
	v := strings.TrimSpace(r.FormValue(name))
	if v == "" {
		return empty, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("valoare invalidă: %q (un număr; 0 = nelimitat)", v)
	}
	return n, nil
}

func (s *Server) quarantineDefaults(w http.ResponseWriter, r *http.Request) {
	var l outmail.Limits
	var err error
	d := sites.DefaultOutLimits
	for _, f := range []struct {
		name string
		dst  *int
		def  int
	}{{"hour", &l.PerHour, d.PerHour}, {"day", &l.PerDay, d.PerDay}, {"rcpt", &l.MaxRcpt, d.MaxRcpt}, {"tday", &l.TransDay, d.TransDay}} {
		if err == nil {
			*f.dst, err = formLimit(r, f.name, f.def)
		}
	}
	if err == nil {
		err = s.Sites.SetOutDefaults(l)
	}
	back(w, r, "/quarantine", err, "Limitele implicite au fost salvate")
}

func (s *Server) quarantineNoAuth(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("only") == "1"
	msg := "Oricine de pe server poate trimite din nou e-mail fără autentificare"
	if on {
		msg = "Fără autentificare se poate scrie doar administratorului"
	}
	back(w, r, "/quarantine", s.Sites.SetNoAuthOnlyAdmin(on), msg)
}

func (s *Server) quarantineAdd(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.FormValue("site"), 10, 64)
	if err != nil {
		back(w, r, "/quarantine", errors.New("alege un site"), "")
		return
	}
	reason := "manual"
	if note := strings.TrimSpace(r.FormValue("note")); note != "" {
		reason += " (" + truncate(note, 200) + ")"
	}
	_, err = s.Sites.QuarantineSite(r.Context(), id, sites.HoldReason(reason), "Pus în carantină de "+user(r).Name+".")
	back(w, r, "/quarantine", err, "Site-ul e în carantină: oprit, iar e-mailurile lui sunt reținute. Rezultatul verificării fișierelor apare în câteva momente.")
}

func (s *Server) quarantineRelease(w http.ResponseWriter, r *http.Request) {
	qid, err := idParam(r, "qid")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	action := sites.ReleaseAction(r.FormValue("mail"))
	n, err := s.Sites.ReleaseQuarantine(r.Context(), qid, user(r).Name, truncate(strings.TrimSpace(r.FormValue("note")), 500), action)
	msg := "Site-ul a fost eliberat"
	if action == sites.ReleaseDeliver {
		msg += fmt.Sprintf(": %d e-mailuri reținute se trimit acum", n)
	} else {
		msg += fmt.Sprintf(": %d e-mailuri reținute au fost șterse", n)
	}
	back(w, r, "/quarantine", err, msg)
}

func (s *Server) heldMessage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("msg")
	if !s.Sites.OutQueue.On() || !outmail.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	h, headers, body, err := s.Sites.OutQueue.View(r.Context(), id)
	if err != nil {
		back(w, r, "/quarantine", fmt.Errorf("mesajul nu mai e în coadă: %w", err), "")
		return
	}
	s.render(w, r, "quarantine", "Mesaj reținut", map[string]any{"Message": heldView{Held: h, Reason: sites.HoldReason(h.Hold)},
		"Headers": headers, "Body": body}, "", "")
}

func (s *Server) heldMessageOp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("msg")
	if !s.Sites.OutQueue.On() || !outmail.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	var err error
	msg := ""
	switch r.PathValue("op") {
	case "deliver":
		err, msg = s.Sites.OutQueue.Deliver(r.Context(), id), "Mesajul se trimite"
	case "delete":
		err, msg = s.Sites.OutQueue.Remove(r.Context(), id), "Mesajul a fost șters"
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, "/quarantine", err, msg)
}

// siteOutmail saves a site's own sending limits (admins only).
func (s *Server) siteOutmail(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	p := s.Store.OutPolicy(site.ID)
	var err error
	for _, f := range []struct {
		name string
		dst  *int
	}{{"hour", &p.PerHour}, {"day", &p.PerDay}, {"rcpt", &p.MaxRcpt}, {"tday", &p.TransDay}} {
		if err == nil {
			*f.dst, err = formLimit(r, f.name, -1)
		}
	}
	p.TransSenders = r.FormValue("trans")
	if err == nil {
		err = s.Sites.SetOutPolicy(p)
	}
	back(w, r, fmt.Sprintf("/sites/%d#mail", site.ID), err, "Limitele de trimitere au fost salvate")
}

// outmailData is the "mail sent by the site" card of the site page.
func (s *Server) outmailData(site *store.Site, data map[string]any) {
	if !s.Sites.OutmailOn() {
		return
	}
	p := s.Store.OutPolicy(site.ID)
	data["Out"] = map[string]any{"Policy": p, "Limits": s.Sites.OutLimits(p), "Defaults": s.Sites.OutDefaults(),
		"NoAuth": s.Sites.NoAuthOnlyAdmin(), "Senders": strings.ReplaceAll(p.TransSenders, ",", ", ")}
	if q, err := s.Store.ActiveQuarantine(site.ID); err == nil {
		data["Quarantine"] = q
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
