package sites

import (
	"context"
	"errors"
	"fmt"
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
// SPF, DKIM and DMARC. The ones left to Cloudflare are out.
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
	if recs, err := m.hostMailIn(site.Domain); err == nil {
		for _, r := range recs {
			out = append(out, dnszone.Record{Name: r.Name, Type: r.Type, Content: r.Content})
		}
	}
	released, _ := m.Store.ReleasedDNS(site.ID)
	var ok []dnszone.Record
	for _, r := range out {
		if err := r.Check(site.Domain); err == nil && !released[autoKey(r.Type, r.Name, r.Content)] {
			ok = append(ok, r)
		}
	}
	return ok
}

func userRecords(list []store.DNSRecord) []dnszone.Record {
	out := make([]dnszone.Record, 0, len(list))
	for _, r := range list {
		out = append(out, dnszone.Record{Name: r.Name, Type: r.Type, Content: r.Content, TTL: r.TTL, Priority: r.Priority, Proxied: r.Proxied})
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
	z.Records = m.autoRecords(site)
	for _, r := range userRecords(recs) {
		// Those of the site's other domains, or that only Cloudflare can
		// serve (CNAME on the domain itself), are not for this zone.
		if (r.Name == site.Domain || under(r.Name, site.Domain)) && r.Check(site.Domain) == nil {
			z.Records = append(z.Records, r)
		}
	}
	return z, nil
}

// AutoDNSRecords lists the records the panel manages in a local zone.
func (m *Manager) AutoDNSRecords(site *store.Site) []dnszone.Record { return m.autoRecords(site) }

// SyncLocalDNS writes every local zone (bumping serials that changed) and
// asks root to load them.
func (m *Manager) SyncLocalDNS() error {
	if err := m.syncLocalDNS(); err != nil {
		return err
	}
	m.KickCF()
	return nil
}

func (m *Manager) syncLocalDNS() error {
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
	if err := m.Store.SetLocalDNS(site.ID, on, m.CFLinked(site)); err != nil {
		return err
	}
	return m.SyncLocalDNS()
}

// recordOrigin is the domain of the site that a record's name is part of,
// and whether that domain is synced with Cloudflare.
func (m *Manager) recordOrigin(site *store.Site, name string) (string, bool, error) {
	owners, err := m.cfOwners()
	if err != nil {
		return "", false, err
	}
	targets, err := m.cfTargets(site)
	if err != nil {
		return "", false, err
	}
	linked := func(origin string) bool {
		return slices.ContainsFunc(targets, func(t cfTarget) bool { return t.origin == origin })
	}
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	origin := originOf(owners, name)
	if owners[origin] != site.ID || origin != site.Domain && !linked(origin) {
		origin = site.Domain
	}
	full := dnszone.FQDN(name, origin)
	if by := originOf(owners, full); linked(origin) && owners[by] != site.ID {
		return "", false, fmt.Errorf("%s ține de site-ul %s", full, by)
	}
	return origin, linked(origin), nil
}

// checkRecord validates a new record, or the new form of record id.
func (m *Manager) checkRecord(site *store.Site, id int64, r *dnszone.Record) (linked bool, err error) {
	origin, linked, err := m.recordOrigin(site, r.Name)
	if err != nil {
		return false, err
	}
	if !linked {
		local, err := m.Store.LocalDNS()
		if err != nil {
			return false, err
		}
		if _, ok := local[site.ID]; !ok {
			return false, errors.New("DNS-ul site-ului nu e servit de acest server și nici legat de Cloudflare")
		}
		r.Proxied = false
		if r.TTL == dnszone.AutoTTL {
			r.TTL = 0
		}
		err = r.Check(origin)
		if err != nil {
			return false, err
		}
	} else {
		if r.TTL == 0 {
			r.TTL = dnszone.AutoTTL
		}
		if err := r.CheckFlat(origin); err != nil {
			return true, err
		}
	}
	recs, err := m.Store.DNSRecords(site.ID)
	if err != nil {
		return linked, err
	}
	recs = slices.DeleteFunc(recs, func(x store.DNSRecord) bool { return x.ID == id })
	if len(recs) > 2000 {
		return linked, errors.New("prea multe înregistrări în zonă")
	}
	return linked, dnszone.Conflicts(*r, append(m.autoRecords(site), userRecords(recs)...))
}

// AddDNSRecord adds a user record, right away in Cloudflare too when the
// domain is there.
func (m *Manager) AddDNSRecord(ctx context.Context, siteID int64, r dnszone.Record) error {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	linked, err := m.checkRecord(site, 0, &r)
	if err != nil {
		return err
	}
	n := fromZone(r).toStore(siteID)
	n.UpdatedAt = time.Now().Unix()
	if err := m.Store.AddDNSRecord(&n); err != nil {
		return err
	}
	return m.recordChanged(ctx, siteID, linked, recKey(n.ID), func() error { return m.Store.DeleteDNSRecord(siteID, n.ID) })
}

// UpdateDNSRecord changes a user record.
func (m *Manager) UpdateDNSRecord(ctx context.Context, siteID, id int64, r dnszone.Record) error {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	recs, err := m.Store.DNSRecords(siteID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(recs, func(x store.DNSRecord) bool { return x.ID == id })
	if i < 0 {
		return store.ErrNotFound
	}
	linked, err := m.checkRecord(site, id, &r)
	if err != nil {
		return err
	}
	old, n := recs[i], fromZone(r).toStore(siteID)
	n.ID, n.UpdatedAt = id, time.Now().Unix()
	if err := m.Store.UpdateDNSRecord(&n); err != nil {
		return err
	}
	return m.recordChanged(ctx, siteID, linked, recKey(id), func() error { return m.Store.UpdateDNSRecord(&old) })
}

// recordChanged publishes a change of a user record. One that Cloudflare
// refuses is undone; when Cloudflare can't be reached the change stays and
// is sent by a later sync.
func (m *Manager) recordChanged(ctx context.Context, siteID int64, linked bool, key string, undo func() error) error {
	var res cfResult
	var err error
	if linked {
		res, err = m.syncSiteLocked(ctx, siteID)
		if e := res.rejected[key]; e != nil {
			return errors.Join(e, undo())
		}
	}
	if e := m.syncLocalDNS(); e != nil {
		return e
	}
	if err = errors.Join(err, res.err()); err != nil {
		return fmt.Errorf("salvat în panel, dar sincronizarea cu Cloudflare nu e completă (se reîncearcă): %w", err)
	}
	return nil
}

// DeleteDNSRecord removes a user record.
func (m *Manager) DeleteDNSRecord(ctx context.Context, siteID, id int64) error {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if err := m.Store.DeleteDNSRecord(siteID, id); err != nil {
		return err
	}
	return m.recordChanged(ctx, siteID, m.CFLinked(site), "", nil)
}

// syncLocalDNSLogged is SyncLocalDNS for callers that must not fail on it.
func (m *Manager) syncLocalDNSLogged() {
	if err := m.SyncLocalDNS(); err != nil {
		log.Printf("DNS local: %v", err)
	}
}

// syncLocalDNSOnly is the same without waking the Cloudflare sync.
func (m *Manager) syncLocalDNSOnly() {
	if err := m.syncLocalDNS(); err != nil {
		log.Printf("DNS local: %v", err)
	}
}
