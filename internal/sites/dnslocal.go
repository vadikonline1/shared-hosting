package sites

import (
	"context"
	"errors"
	"log"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// SettingNameservers: the host names of this server's DNS, comma separated.
const SettingNameservers = "dns_nameservers"

var ErrLocalDNSOff = errors.New("serverul DNS local (BIND) nu e instalat")

// LocalDNSOn reports whether BIND is installed for local zones.
func (m *Manager) LocalDNSOn() bool { return m.LocalDNS != nil }

// Nameservers are the NS names of local zones: the setting, or ns1./ns2.
// of the panel's host name.
func (m *Manager) Nameservers() []string {
	var out []string
	for _, f := range strings.FieldsFunc(m.Store.Setting(SettingNameservers), func(r rune) bool { return r == ',' || r == ' ' }) {
		f = strings.TrimSuffix(strings.ToLower(f), ".")
		if dnszone.ValidName(f, false) && strings.Contains(f, ".") && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	host := m.MailHost
	if m.OLS != nil && m.OLS.PanelHost != "" {
		host = m.OLS.PanelHost
	}
	if len(out) == 0 && host != "" {
		base := host
		if i := strings.Index(base, "."); i > 0 && strings.Count(base, ".") >= 2 {
			base = base[i+1:]
		}
		out = []string{"ns1." + base, "ns2." + base}
	}
	return out
}

// SetNameservers validates and stores the NS names.
func (m *Manager) SetNameservers(v string) error {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		f = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(f)), ".")
		if !dnszone.ValidName(f, false) || !strings.Contains(f, ".") {
			return errors.New("nume de server DNS invalid: " + f)
		}
		out = append(out, f)
	}
	if len(out) > 4 {
		return errors.New("cel mult 4 servere de nume")
	}
	if err := m.Store.SetSetting(SettingNameservers, strings.Join(out, ",")); err != nil {
		return err
	}
	return m.SyncLocalDNS()
}

func addrType(ip net.IP) string {
	if ip.To4() == nil {
		return "AAAA"
	}
	return "A"
}

// autoRecords are the records the panel keeps in a local zone: the site's
// host names, glue for nameservers inside the zone and, with mail, MX,
// SPF, DKIM and DMARC.
func (m *Manager) autoRecords(site *store.Site) []dnszone.Record {
	var out []dnszone.Record
	ip := net.ParseIP(m.PublicIP())
	if ip != nil {
		for _, n := range m.dnsNames(site) {
			out = append(out, dnszone.Record{Name: n, Type: addrType(ip), Content: ip.String()})
		}
		hosts, _ := m.Store.SiteHosts(site.ID)
		var subs []string
		for _, h := range hosts {
			if under(h.Host, site.Domain) {
				subs = append(subs, h.Host)
				out = append(out, dnszone.Record{Name: h.Host, Type: addrType(ip), Content: ip.String()})
			}
		}
		for _, ns := range m.Nameservers() {
			if strings.HasSuffix(ns, "."+site.Domain) && !slices.Contains(m.dnsNames(site), ns) && !slices.Contains(subs, ns) {
				out = append(out, dnszone.Record{Name: ns, Type: addrType(ip), Content: ip.String()})
			}
		}
	}
	if m.Mail != nil && m.Store.MailEnabled(site.ID) {
		if recs, err := m.MailRecords(site); err == nil {
			for _, r := range recs {
				out = append(out, dnszone.Record{Name: r.Name, Type: r.Type, Content: r.Content, Priority: r.Priority})
			}
		}
	}
	var ok []dnszone.Record
	for _, r := range out {
		if err := r.Check(site.Domain); err == nil {
			ok = append(ok, r)
		}
	}
	return ok
}

func userRecords(list []store.DNSRecord) []dnszone.Record {
	out := make([]dnszone.Record, 0, len(list))
	for _, r := range list {
		out = append(out, dnszone.Record{Name: r.Name, Type: r.Type, Content: r.Content, TTL: r.TTL, Priority: r.Priority})
	}
	return out
}

// LocalZone is a site's zone as it would be served now.
func (m *Manager) LocalZone(site *store.Site) (dnszone.Zone, error) {
	recs, err := m.Store.DNSRecords(site.ID)
	if err != nil {
		return dnszone.Zone{}, err
	}
	z := dnszone.Zone{Origin: site.Domain, NS: m.Nameservers()}
	z.Records = append(m.autoRecords(site), userRecords(recs)...)
	return z, nil
}

// AutoDNSRecords lists the records the panel manages in a local zone.
func (m *Manager) AutoDNSRecords(site *store.Site) []dnszone.Record { return m.autoRecords(site) }

// SyncLocalDNS writes every local zone (bumping serials that changed) and
// asks root to load them.
func (m *Manager) SyncLocalDNS() error {
	if m.LocalDNS == nil {
		return nil
	}
	m.dnsMu.Lock()
	defer m.dnsMu.Unlock()
	local, err := m.Store.LocalDNS()
	if err != nil {
		return err
	}
	var zones []dnszone.Zone
	for id, d := range local {
		site, err := m.Store.Site(id)
		if err != nil {
			continue
		}
		z, err := m.LocalZone(site)
		if err != nil {
			return err
		}
		h := dnszone.Hash(z)
		z.Serial = d.Serial
		if h != d.Hash || d.Serial == 0 {
			z.Serial = dnszone.NextSerial(d.Serial, time.Now())
			if err := m.Store.SetDNSSerial(id, z.Serial, h); err != nil {
				return err
			}
		}
		zones = append(zones, z)
	}
	slices.SortFunc(zones, func(a, b dnszone.Zone) int { return strings.Compare(a.Origin, b.Origin) })
	if err := m.LocalDNS.Write(zones); err != nil {
		return err
	}
	// Port 53 is opened only while there are zones to serve.
	if (m.dnsZones > 0) != (len(zones) > 0) && m.OnDNSPorts != nil {
		m.OnDNSPorts()
	}
	m.dnsZones = len(zones)
	return nil
}

// SetLocalDNS serves (or stops serving) a site's zone from this server.
func (m *Manager) SetLocalDNS(ctx context.Context, siteID int64, on bool) error {
	if m.LocalDNS == nil {
		return ErrLocalDNSOff
	}
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if on {
		if net.ParseIP(m.PublicIP()) == nil {
			return errors.New("IP-ul public al serverului nu e setat (Setări)")
		}
		if err := m.Services.Ensure(ctx, "dns", 60*time.Second); err != nil {
			return err
		}
	}
	if err := m.Store.SetLocalDNS(site.ID, on); err != nil {
		return err
	}
	return m.SyncLocalDNS()
}

// AddDNSRecord adds a user record to a local zone.
func (m *Manager) AddDNSRecord(siteID int64, r dnszone.Record) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	local, err := m.Store.LocalDNS()
	if err != nil {
		return err
	}
	if _, ok := local[siteID]; !ok {
		return errors.New("DNS-ul site-ului nu e servit de acest server")
	}
	if err := r.Check(site.Domain); err != nil {
		return err
	}
	z, err := m.LocalZone(site)
	if err != nil {
		return err
	}
	if err := dnszone.Conflicts(r, z.Records); err != nil {
		return err
	}
	if len(z.Records) > 500 {
		return errors.New("prea multe înregistrări în zonă")
	}
	if err := m.Store.AddDNSRecord(&store.DNSRecord{SiteID: siteID, Name: r.Name, Type: r.Type, Content: r.Content, TTL: r.TTL, Priority: r.Priority}); err != nil {
		return err
	}
	return m.SyncLocalDNS()
}

// DeleteDNSRecord removes a user record.
func (m *Manager) DeleteDNSRecord(siteID, id int64) error {
	if err := m.Store.DeleteDNSRecord(siteID, id); err != nil {
		return err
	}
	return m.SyncLocalDNS()
}

// syncLocalDNSLogged is SyncLocalDNS for callers that must not fail on it.
func (m *Manager) syncLocalDNSLogged() {
	if err := m.SyncLocalDNS(); err != nil {
		log.Printf("DNS local: %v", err)
	}
}
