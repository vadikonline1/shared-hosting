package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// dnsRow is a record as the "DNS" tab shows it. Key is what ?edit= takes: the
// id, or the key of one made by the panel (ID 0).
type dnsRow struct {
	ID  int64
	Key string
	dnszone.Record
}

// dnsEditForm is the form of a record (Key "new": one to add).
type dnsEditForm struct {
	dnsRow
	Action   string
	MailHost bool // mail.<domain>, which MX and SPF name
}

// dnsDraft keeps what was typed when a record is refused. A cookie, so that a
// link can't fill the form.
const dnsDraft = "hpanel_dns"

// dnsData fills the "DNS" tab: records, local zone and Cloudflare state.
func (s *Server) dnsData(r *http.Request, site *store.Site, data map[string]any) {
	data["DNSOn"] = s.Sites.LocalDNSOn()
	data["DNSTypes"] = dnszone.Types
	local, _ := s.Store.LocalDNS()
	d, isLocal := local[site.ID]
	linked := s.Sites.CFLinked(site)
	data["DNSLocal"], data["DNSLinked"] = isLocal, linked
	if !isLocal && !linked {
		return
	}
	data["DNSEdit"] = !linked || user(r).IsAdmin()
	if linked {
		data["DNSState"], data["DNSSync"] = s.Sites.CFState(site.ID), s.Sites.CFSyncOn()
	}
	data["DNSReleased"] = s.Sites.ReleasedRecords(site)
	var rows []dnsRow
	for _, a := range s.Sites.AutoDNSRecords(site) {
		rows = append(rows, dnsRow{Key: a.Key, Record: a.Record})
	}
	recs, _ := s.Store.DNSRecords(site.ID)
	for _, x := range recs {
		rows = append(rows, dnsRow{x.ID, strconv.FormatInt(x.ID, 10), dnszone.Record{Name: x.Name, Type: x.Type, Content: x.Content, TTL: x.TTL, Priority: x.Priority, Proxied: x.Proxied}})
	}
	data["DNSRows"] = rows
	if key := r.URL.Query().Get("edit"); key != "" && data["DNSEdit"] == true {
		if f := dnsEditing(r, site, rows, key); f != nil {
			data["DNSForm"] = f
		}
	}
	if !isLocal {
		return
	}
	data["DNSSerial"] = d.Serial
	data["DNSNS"] = s.Sites.Nameservers()
	if s.DNSStatus != "" {
		st := dnszone.ReadStatus(s.DNSStatus)
		data["DNSApplied"] = st.Time
		data["DNSZoneStatus"] = st.Zones[site.Domain]
		data["DNSError"] = st.Error
	}
}

// dnsEditing is the form of the record that ?edit= names, nil without one.
func dnsEditing(r *http.Request, site *store.Site, rows []dnsRow, key string) *dnsEditForm {
	f := &dnsEditForm{dnsRow: dnsRow{Key: key, Record: dnszone.Record{Type: "A", TTL: dnszone.AutoTTL}}}
	if key != "new" {
		i := slices.IndexFunc(rows, func(x dnsRow) bool { return x.Key == key })
		if i < 0 {
			return nil
		}
		f.dnsRow = rows[i]
	}
	switch base := fmt.Sprintf("/sites/%d/dns/", site.ID); {
	case key == "new":
		f.Action = base + "records"
	case f.ID == 0:
		f.Action = base + "auto"
		f.MailHost = f.Name == mail.Host(site.Domain)
	default:
		f.Action = base + "records/" + key
	}
	if c, err := r.Cookie(dnsDraft); err == nil && r.URL.Query().Get("draft") == "1" {
		if v, err := url.ParseQuery(c.Value); err == nil && v.Get("edit") == key {
			f.Record = dnsValues(v)
			if f.TTL == 0 {
				f.TTL = dnszone.AutoTTL
			}
		}
	}
	return f
}

func (s *Server) dnsLocal(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	on := r.FormValue("on") == "1"
	err := s.Sites.SetLocalDNS(r.Context(), site.ID, on)
	msg := "DNS-ul site-ului e servit acum de acest server: setează serverele de nume la registrar"
	if !on {
		msg = "DNS-ul local a fost oprit pentru acest site"
	}
	back(w, r, fmt.Sprintf("/sites/%d#dns", site.ID), err, msg)
}

// dnsSite is the site whose records the user may change. The records of a
// domain in Cloudflare are the administrator's account: clients only see them.
func (s *Server) dnsSite(w http.ResponseWriter, r *http.Request) (*store.Site, bool) {
	site, ok := s.siteFromPath(w, r)
	if ok && s.Sites.CFLinked(site) && !user(r).IsAdmin() {
		http.Error(w, "acces permis doar administratorilor", http.StatusForbidden)
		return nil, false
	}
	return site, ok
}

func dnsForm(r *http.Request) dnszone.Record {
	_ = r.ParseForm()
	return dnsValues(r.Form)
}

func dnsValues(v url.Values) dnszone.Record {
	ttl, _ := strconv.Atoi(v.Get("ttl"))
	prio, _ := strconv.Atoi(v.Get("priority"))
	return dnszone.Record{Name: v.Get("name"), Type: v.Get("type"), Content: v.Get("content"),
		TTL: ttl, Priority: prio, Proxied: v.Get("proxied") == "1"}
}

// dnsSaved goes back to the tab; a refused record is open again there, with
// what was typed.
func dnsSaved(w http.ResponseWriter, r *http.Request, site *store.Site, key string, err error, ok string) {
	to := dnsTab(site)
	if err != nil {
		v := url.Values{"edit": {key}}
		for _, k := range []string{"name", "type", "content", "ttl", "priority", "proxied"} {
			v.Set(k, r.FormValue(k))
		}
		if d := v.Encode(); len(d) < 3800 {
			http.SetCookie(w, &http.Cookie{Name: dnsDraft, Value: d, Path: "/", MaxAge: 60, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			to = fmt.Sprintf("/sites/%d?%s#dns", site.ID, url.Values{"edit": {key}, "draft": {"1"}}.Encode())
		}
	}
	back(w, r, to, err, ok)
}

func dnsTab(site *store.Site) string { return fmt.Sprintf("/sites/%d#dns", site.ID) }

func (s *Server) dnsAdd(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.dnsSite(w, r); ok {
		dnsSaved(w, r, site, "new", s.Sites.AddDNSRecord(r.Context(), site.ID, dnsForm(r)), "Înregistrare adăugată")
	}
}

func (s *Server) dnsEdit(w http.ResponseWriter, r *http.Request) {
	site, ok := s.dnsSite(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "rec")
	if err == nil {
		err = s.Sites.UpdateDNSRecord(r.Context(), site.ID, id, dnsForm(r))
	}
	dnsSaved(w, r, site, r.PathValue("rec"), err, "Înregistrare modificată")
}

// dnsEditAuto changes a record the panel made.
func (s *Server) dnsEditAuto(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.dnsSite(w, r); ok {
		key := r.FormValue("key")
		dnsSaved(w, r, site, key, s.Sites.UpdateAutoDNS(r.Context(), site.ID, key, dnsForm(r)), "Înregistrare modificată")
	}
}

func (s *Server) dnsDelete(w http.ResponseWriter, r *http.Request) {
	site, ok := s.dnsSite(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "rec")
	if err == nil {
		err = s.Sites.DeleteDNSRecord(r.Context(), site.ID, id)
	}
	back(w, r, dnsTab(site), err, "Înregistrare ștearsă")
}

func (s *Server) dnsSync(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.siteFromPath(w, r); ok {
		msg, err := s.Sites.SyncSiteCF(r.Context(), site.ID)
		back(w, r, dnsTab(site), err, "Sincronizat: "+msg)
	}
}

func (s *Server) dnsRestore(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.dnsSite(w, r); ok {
		err := s.Sites.RestoreAutoDNS(r.Context(), site.ID, r.FormValue("key"))
		back(w, r, dnsTab(site), err, "Înregistrarea e gestionată din nou de panel")
	}
}

// dnsSyncAll syncs every site. With many of them it goes on after the answer.
func (s *Server) dnsSyncAll(w http.ResponseWriter, r *http.Request) {
	to := "/sites"
	if r.FormValue("from") == "settings" {
		to = "/settings#cloudflare"
	}
	type result struct {
		msg string
		err error
	}
	done := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
		defer cancel()
		msg, err := s.Sites.SyncAllCF(ctx, true)
		if err != nil {
			log.Printf("sincronizare Cloudflare: %v", err)
		}
		done <- result{msg, err}
	}()
	select {
	case d := <-done:
		back(w, r, to, d.err, "Sincronizare terminată. "+d.msg)
	case <-time.After(40 * time.Second):
		back(w, r, to, nil, "Sincronizarea durează mai mult și continuă în fundal; rezultatul apare în tab-ul DNS al fiecărui site")
	}
}
