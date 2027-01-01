package sites

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/mail"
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

// autoRecords are the records the panel keeps in a local zone, without the
// released ones.
func (m *Manager) autoRecords(site *store.Site) []dnszone.Record {
	released, _ := m.Store.ReleasedDNS(site.ID)
	var out []dnszone.Record
	for _, r := range m.allAutoRecords(site) {
		if err := r.Check(site.Domain); err == nil && !released[autoKey(r.Type, r.Name, r.Content)] {
			out = append(out, r)
		}
	}
	return out
}

// allAutoRecords are the site's host names, glue for nameservers inside the
// zone and, with mail, MX, SPF, DKIM and DMARC.
func (m *Manager) allAutoRecords(site *store.Site) []dnszone.Record {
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
	return slices.DeleteFunc(out, func(r dnszone.Record) bool { return r.Check(site.Domain) != nil })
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
	// A subdomain with a site of its own is part of this zone as well.
	own := map[string]bool{}
	for _, r := range recs {
		own[r.Name] = own[r.Name] || isAddr(r.Type)
	}
	for _, r := range z.Records {
		own[r.Name] = own[r.Name] || isAddr(r.Type)
	}
	if ip := net.ParseIP(m.PublicIP()); ip != nil {
		for _, sub := range m.SubSites(site) {
			for _, n := range m.dnsNames(&sub) {
				if r := (dnszone.Record{Name: n, Type: addrType(ip), Content: ip.String()}); !own[n] && r.Check(site.Domain) == nil {
					own[n] = true
					z.Records = append(z.Records, r)
				}
			}
		}
	}
	for _, r := range userRecords(recs) {
		// Those of the site's other domains, or that only Cloudflare can
		// serve (CNAME on the domain itself), are not for this zone.
		if (r.Name == site.Domain || under(r.Name, site.Domain)) && r.Check(site.Domain) == nil {
			z.Records = append(z.Records, r)
		}
	}
	return z, nil
}

// AutoDNS is a record the panel makes itself; Key names it.
type AutoDNS struct {
	Key string
	dnszone.Record
}

// AutoDNSRecords lists the records the panel makes for a site, also for its
// domains that have their own zone in Cloudflare. Those in Cloudflare have
// the TTL and proxy state from there.
func (m *Manager) AutoDNSRecords(site *store.Site) []AutoDNS {
	recs := m.autoRecords(site)
	released, _ := m.Store.ReleasedDNS(site.ID)
	targets, _ := m.cfTargets(site)
	for _, t := range targets {
		if t.origin == site.Domain {
			continue
		}
		autos, _ := m.cfAutos(t)
		for _, key := range slices.Sorted(maps.Keys(autos)) {
			if a := autos[key]; !released[key] {
				recs = append(recs, dnszone.Record{Name: a.Name, Type: a.Type, Content: a.Content, Priority: a.Priority, TTL: dnszone.AutoTTL})
			}
		}
	}
	links, _ := m.Store.DNSLinks(site.ID)
	out := make([]AutoDNS, 0, len(recs))
	for _, r := range recs {
		key := autoKey(r.Type, r.Name, r.Content)
		if l, ok := links[key]; ok {
			there := parseCFRec(l.There)
			r.TTL, r.Proxied = there.TTL, there.Proxied
		}
		out = append(out, AutoDNS{key, r})
	}
	return out
}

// pruneReleased forgets the released host records of a site that is only
// served here once the host is gone, so that a new one starts afresh. The
// Cloudflare sync does the same for the others.
func (m *Manager) pruneReleased(site *store.Site) error {
	released, err := m.Store.ReleasedDNS(site.ID)
	if err != nil || len(released) == 0 || net.ParseIP(m.PublicIP()) == nil || m.CFLinked(site) {
		return err
	}
	now := map[string]bool{mailHostKey(site): true} // stays while mail is off
	for _, r := range m.allAutoRecords(site) {
		now[autoKey(r.Type, r.Name, r.Content)] = true
	}
	for key := range released {
		if strings.HasPrefix(key, "auto:addr ") && !now[key] {
			if err := m.Store.SetReleasedDNS(site.ID, key, false); err != nil {
				return err
			}
		}
	}
	return nil
}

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
		if err := m.pruneReleased(site); err != nil {
			return err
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

// checkRecord validates a new record, or the new form of the one with a link
// key (of a user or automatic).
func (m *Manager) checkRecord(site *store.Site, key string, r *dnszone.Record) (linked bool, err error) {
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
	recs = slices.DeleteFunc(recs, func(x store.DNSRecord) bool { return recKey(x.ID) == key })
	if len(recs) > 2000 {
		return linked, errors.New("prea multe înregistrări în zonă")
	}
	if r.Proxied && r.Name == mail.Host(site.Domain) && m.Store.MailEnabled(site.ID) {
		return linked, fmt.Errorf("%s nu poate trece prin proxy-ul Cloudflare (norul portocaliu): acesta lasă doar traficul web, iar e-mailul s-ar opri", r.Name)
	}
	others := userRecords(recs)
	for _, a := range m.AutoDNSRecords(site) {
		if a.Key != key {
			others = append(others, a.Record)
		}
	}
	return linked, dnszone.Conflicts(*r, others)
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
	linked, err := m.checkRecord(site, "", &r)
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
	linked, err := m.checkRecord(site, recKey(id), &r)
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

// UpdateAutoDNS changes a record the panel makes itself. With another name,
// type or value the panel stops making it (RestoreAutoDNS takes it back) and
// it becomes a user record. The TTL and proxy state are Cloudflare's, so
// there changing only those leaves it automatic.
func (m *Manager) UpdateAutoDNS(ctx context.Context, siteID int64, key string, r dnszone.Record) error {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	autos := m.AutoDNSRecords(site)
	i := slices.IndexFunc(autos, func(a AutoDNS) bool { return a.Key == key })
	if i < 0 {
		return errors.New("înregistrarea nu mai e automată: reîncarcă pagina și modific-o din listă")
	}
	a := autos[i].Record
	_, inCF, err := m.recordOrigin(site, a.Name)
	if err != nil {
		return err
	}
	linked, err := m.checkRecord(site, key, &r)
	if err != nil {
		return err
	}
	var link store.DNSLink
	if inCF {
		links, err := m.Store.DNSLinks(siteID)
		if err != nil {
			return err
		}
		if _, ok := links[key]; !ok { // not there yet
			res, err := m.syncSiteLocked(ctx, siteID)
			if links, _ = m.Store.DNSLinks(siteID); links[key].CFID == "" {
				return errors.Join(err, res.err(), fmt.Errorf("%s nu e în Cloudflare, doar în zona locală sau schimbată între timp: reîncarcă pagina", AutoName(key)))
			}
		}
		link = links[key]
	}
	n, was := fromZone(r), fromZone(a)
	if n == was {
		return nil
	}
	if inCF && linked && n.core() == was.core() {
		c, err := m.dns()
		if err != nil {
			return err
		}
		got, err := c.PatchRecord(ctx, link.Zone, link.CFID, n.toCF(""))
		if err != nil {
			return err
		}
		link.There, link.Modified = fromCF(got).json(), got.ModifiedOn.UnixMilli()
		if err := m.Store.SetDNSLink(siteID, link); err != nil {
			return err
		}
		res, err := m.syncSiteLocked(ctx, siteID) // notes the domain's proxy state
		return errors.Join(err, res.err())
	}

	rec := n.toStore(siteID)
	rec.UpdatedAt = time.Now().Unix()
	if err := m.Store.AddDNSRecord(&rec); err != nil {
		return err
	}
	now := recKey(rec.ID)
	undo := func() error {
		links, err := m.Store.DNSLinks(siteID)
		if l, ok := links[now]; ok {
			l.Key = key
			err = errors.Join(m.Store.SetDNSLink(siteID, l), m.Store.DeleteDNSLink(siteID, now))
		}
		err = errors.Join(err, m.Store.DeleteDNSRecord(siteID, rec.ID), m.Store.SetReleasedDNS(siteID, key, false))
		if inCF { // puts back what was already changed there
			_, _ = m.syncSiteLocked(ctx, siteID)
		}
		return err
	}
	if err := m.Store.SetReleasedDNS(siteID, key, true); err != nil {
		return errors.Join(err, undo())
	}
	// The same record in Cloudflare is changed in place. Under another name
	// it is deleted by its old link and made again.
	if inCF && r.Name == a.Name {
		link.Key = now
		if err := errors.Join(m.Store.SetDNSLink(siteID, link), m.Store.DeleteDNSLink(siteID, key)); err != nil {
			return errors.Join(err, undo())
		}
	}
	return m.recordChanged(ctx, siteID, linked || inCF, now, undo)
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
