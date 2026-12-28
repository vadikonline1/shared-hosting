package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// dnsRow is a record as the "DNS" tab shows it (ID 0 = made by the panel).
type dnsRow struct {
	ID int64
	dnszone.Record
}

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
		data["DNSReleased"] = s.Sites.ReleasedRecords(site)
	}
	var rows []dnsRow
	for _, a := range s.Sites.AutoDNSRecords(site) {
		rows = append(rows, dnsRow{Record: a})
	}
	recs, _ := s.Store.DNSRecords(site.ID)
	for _, x := range recs {
		row := dnsRow{x.ID, dnszone.Record{Name: x.Name, Type: x.Type, Content: x.Content, TTL: x.TTL, Priority: x.Priority, Proxied: x.Proxied}}
		rows = append(rows, row)
		if strconv.FormatInt(x.ID, 10) == r.URL.Query().Get("edit") {
			data["DNSRec"] = row
		}
	}
	data["DNSRows"] = rows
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
	ttl, _ := strconv.Atoi(r.FormValue("ttl"))
	prio, _ := strconv.Atoi(r.FormValue("priority"))
	return dnszone.Record{Name: r.FormValue("name"), Type: r.FormValue("type"), Content: r.FormValue("content"),
		TTL: ttl, Priority: prio, Proxied: r.FormValue("proxied") == "1"}
}

func dnsTab(site *store.Site) string { return fmt.Sprintf("/sites/%d#dns", site.ID) }

func (s *Server) dnsAdd(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.dnsSite(w, r); ok {
		back(w, r, dnsTab(site), s.Sites.AddDNSRecord(r.Context(), site.ID, dnsForm(r)), "Înregistrare adăugată")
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
	back(w, r, dnsTab(site), err, "Înregistrare modificată")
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
	if site, ok := s.siteFromPath(w, r); ok {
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
