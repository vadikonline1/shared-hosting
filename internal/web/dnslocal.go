package web

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// dnsData fills the "DNS" tab: local zone state, records and nameservers.
func (s *Server) dnsData(site *store.Site, data map[string]any) {
	data["DNSOn"] = s.Sites.LocalDNSOn()
	data["DNSTypes"] = dnszone.Types
	local, _ := s.Store.LocalDNS()
	d, isLocal := local[site.ID]
	data["DNSLocal"] = isLocal
	if !isLocal {
		return
	}
	data["DNSSerial"] = d.Serial
	data["DNSNS"] = s.Sites.Nameservers()
	data["DNSAuto"] = s.Sites.AutoDNSRecords(site)
	recs, _ := s.Store.DNSRecords(site.ID)
	data["DNSRecords"] = recs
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

func (s *Server) dnsAdd(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	ttl, _ := strconv.Atoi(r.FormValue("ttl"))
	prio, _ := strconv.Atoi(r.FormValue("priority"))
	rec := dnszone.Record{Name: r.FormValue("name"), Type: r.FormValue("type"), Content: r.FormValue("content"), TTL: ttl, Priority: prio}
	err := s.Sites.AddDNSRecord(site.ID, rec)
	back(w, r, fmt.Sprintf("/sites/%d#dns", site.ID), err, "Înregistrare adăugată")
}

func (s *Server) dnsDelete(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "rec")
	if err == nil {
		err = s.Sites.DeleteDNSRecord(site.ID, id)
	}
	back(w, r, fmt.Sprintf("/sites/%d#dns", site.ID), err, "Înregistrare ștearsă")
}
