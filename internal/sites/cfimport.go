package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/validate"
)

// Import of the domains that are already in the Cloudflare account: the panel
// lists them, shows what it would change, and on the user's order makes the
// site and points the domain's names at this server. Unlike the sync, which
// never overwrites what it finds, this takes over the names it is given. What
// is not taken over keeps working where it was: records that only followed
// the domain (CNAME, MX) are first tied to the old address.

// CFAPI is what the import and the protection rules need besides DNSProvider.
type CFAPI interface {
	DNSProvider
	ListZones(ctx context.Context) ([]cloudflare.Zone, error)
	PutRules(ctx context.Context, zone, phase, prefix string, want []cloudflare.Rule, limit int) ([]string, error)
	ZoneSetting(ctx context.Context, zone, name string) (string, error)
	SetZoneSetting(ctx context.Context, zone, name, value string) error
	PurgeCache(ctx context.Context, zone string) error
}

func (m *Manager) cfAPI() (CFAPI, error) {
	c, err := m.dns()
	if err != nil {
		return nil, err
	}
	api, ok := c.(CFAPI)
	if !ok {
		return nil, errors.New("clientul Cloudflare nu poate lista domeniile")
	}
	return api, nil
}

// CFZone is a domain of the account as the panel sees it.
type CFZone struct {
	cloudflare.Zone
	SiteID  int64  // the site it belongs to here (0 = not in the panel)
	Site    string // that site's domain
	Linked  bool   // its DNS is synced
	Here    bool   // the domain leads to this server
	Points  string // where it leads now
	Records int
	Mail    string // where its mail goes
	Err     string
	Before  bool // its records from before the import are kept
	Protect CFProtectState
}

// Importable reports whether the import has something to do for the domain.
func (z CFZone) Importable() bool { return z.Err == "" && !(z.Linked && z.Here) }

// maxZoneScan is how many domains are read whole for the list.
const maxZoneScan = 60

// CFZones lists the domains in the Cloudflare account.
func (m *Manager) CFZones(ctx context.Context) ([]CFZone, error) {
	c, err := m.cfAPI()
	if err != nil {
		return nil, err
	}
	zones, err := c.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CFZone, len(zones))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for i, z := range zones {
		z.Name = strings.ToLower(z.Name)
		out[i] = m.zoneState(z)
		if i >= maxZoneScan {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			recs, err := c.ListRecords(ctx, z.ID)
			if err != nil {
				out[i].Err = err.Error()
				return
			}
			m.describeZone(&out[i], recs)
		})
	}
	wg.Wait()
	return out, nil
}

// zoneState finds the site a zone's domain belongs to.
func (m *Manager) zoneState(z cloudflare.Zone) CFZone {
	out := CFZone{Zone: z, Protect: m.CFProtectState(z.ID), Before: m.Store.Setting(beforeKey(z.ID)) != ""}
	if site, h := m.siteOf(z.Name); h != nil {
		out.SiteID, out.Site, out.Linked = site.ID, site.Domain, h.CFZone == z.ID
	} else if site != nil {
		out.SiteID, out.Site, out.Linked = site.ID, site.Domain, site.CFZone == z.ID
	}
	return out
}

func (m *Manager) describeZone(z *CFZone, recs []cloudflare.Record) {
	ip := m.PublicIP()
	z.Records = len(recs)
	var to []string
	for _, r := range recs {
		switch {
		case r.Name == z.Name && isAddr(r.Type):
			to = append(to, r.Content)
		case r.Name == z.Name && r.Type == "MX" && z.Mail == "":
			z.Mail = r.Content
		}
	}
	z.Points = strings.Join(to, ", ")
	z.Here = len(to) == 1 && to[0] == ip
}

// siteOf is the site that serves a domain, with its host when it is not the
// site's main domain.
func (m *Manager) siteOf(domain string) (*store.Site, *store.SiteHost) {
	list, _ := m.Store.Sites()
	all, _ := m.Store.AllSiteHosts()
	for i := range list {
		if list[i].Domain == domain {
			return &list[i], nil
		}
		for j, h := range all[list[i].ID] {
			if h.Host == domain {
				return &list[i], &all[list[i].ID][j]
			}
		}
	}
	return nil, nil
}

// CFChange is one step of an import: the records Old at Name become New.
type CFChange struct {
	Name     string
	Old, New []cloudflare.Record
	Here     bool // now leads to this server; else it stays at its old address
}

// CFSub is a subdomain of an imported domain that can move with it.
type CFSub struct {
	Name, Points string
	Same         bool // on the same server as the domain until now
}

// CFPlan is what importing a domain would do.
type CFPlan struct {
	Zone     CFZone
	Changes  []CFChange
	Same     int      // names already as they should be
	Mail     []string // mail servers of the domain now
	MailOn   bool     // mail is already enabled in the panel for it
	Subs     []CFSub
	Warnings []string
	Proxied  bool // the domain is behind Cloudflare's proxy now
}

// serverIP is the address imported domains are pointed at. An address of a
// local network would take them off the Internet.
func (m *Manager) serverIP() (net.IP, error) {
	ip := net.ParseIP(m.PublicIP())
	if ip == nil {
		return nil, errors.New("IP-ul public al serverului nu e setat (Setări → Rețea)")
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return nil, fmt.Errorf("adresa serverului din Setări → Rețea (%s) e din rețeaua locală: domeniile trimise acolo nu s-ar mai deschide din Internet. Scrie acolo IP-ul public", ip)
	}
	return ip, nil
}

// notSites are names that serve programs, not web pages.
var notSites = []string{"mail", "smtp", "imap", "pop", "pop3", "ftp", "webmail", "autodiscover", "autoconfig", "cpanel", "whm", "webdisk",
	"cpcontacts", "cpcalendars", "ns1", "ns2", "ns3", "ns4", "mx", "mx1", "mx2", "relay", "vpn", "ssh"}

// PlanImport shows what ImportZone would change, before anything is done.
// Zones and records are read again when it is carried out.
func (m *Manager) PlanImport(ctx context.Context, zoneID string) (*CFPlan, error) {
	c, err := m.cfAPI()
	if err != nil {
		return nil, err
	}
	ip, err := m.serverIP()
	if err != nil {
		return nil, err
	}
	z, err := m.zoneByID(ctx, c, zoneID)
	if err != nil {
		return nil, err
	}
	recs, err := c.ListRecords(ctx, z.ID)
	if err != nil {
		return nil, err
	}
	p := &CFPlan{Zone: m.zoneState(z)}
	m.describeZone(&p.Zone, recs)
	site, _ := m.siteOf(z.Name)
	p.MailOn = site != nil && site.Domain == z.Name && m.MailOn() && m.Store.MailEnabled(site.ID)
	names := m.zoneNames(z.Name)
	changes := planChanges(recs, z.Name, names, ip, m.hosted, p.MailOn)
	// SyncDNS makes it for a domain connected for the first time.
	if any := "*." + z.Name; (site == nil || site.Domain == z.Name && site.CFZone == "") && !slices.Contains(names, any) &&
		!slices.ContainsFunc(recs, func(r cloudflare.Record) bool { return r.Name == any && isAddr(r.Type) }) {
		changes = append(changes, CFChange{Name: any, New: []cloudflare.Record{{Type: addrType(ip), Name: any, Content: ip.String()}}, Here: true})
	}
	for _, ch := range changes {
		if ch.same() {
			p.Same++
		} else {
			p.Changes = append(p.Changes, ch)
		}
	}
	old := map[string]bool{}
	for _, r := range recs {
		if r.Name == z.Name && isAddr(r.Type) {
			old[r.Content] = true
			p.Proxied = p.Proxied || r.Proxied
		}
		if r.Name == z.Name && r.Type == "MX" {
			p.Mail = append(p.Mail, r.Content)
		}
		if r.Name == "*."+z.Name && isAddr(r.Type) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("Înregistrarea *.%s (toate subdomeniile nescrise separat) rămâne la adresa veche.", z.Name))
		}
	}
	for _, r := range recs {
		if r.Type == "MX" && !p.MailOn && slices.Contains(names, r.Content) && !slices.ContainsFunc(changes, func(ch CFChange) bool {
			return ch.same() && ch.Name == r.Content || len(ch.Old) == 1 && ch.Old[0].ID == r.ID
		}) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("E-mailul merge acum la %s, care se mută pe acest server. Mută și e-mailul, altfel mesajele nu mai ajung.", r.Content))
		}
	}
	seen := map[string]bool{}
	for _, r := range recs {
		if !isAddr(r.Type) || slices.Contains(names, r.Name) || seen[r.Name] || m.hosted(r.Name) || r.Name == m.OLS.PanelHost {
			continue
		}
		if first, _, _ := strings.Cut(r.Name, "."); slices.Contains(notSites, first) {
			continue
		}
		if d, err := validate.Domain(r.Name); err != nil || d != r.Name {
			continue // *.example, _dmarc…
		}
		seen[r.Name] = true
		p.Subs = append(p.Subs, CFSub{Name: r.Name, Points: r.Content, Same: old[r.Content] || r.Content == z.Name})
	}
	return p, nil
}

func (m *Manager) zoneByID(ctx context.Context, c CFAPI, id string) (cloudflare.Zone, error) {
	list, err := c.ListZones(ctx)
	if err != nil {
		return cloudflare.Zone{}, err
	}
	for _, z := range list {
		if z.ID == id {
			z.Name = strings.ToLower(z.Name)
			return z, nil
		}
	}
	return cloudflare.Zone{}, cloudflare.ErrNoZone
}

// zoneNames are the names of a domain that the panel serves, or will.
func (m *Manager) zoneNames(domain string) []string {
	site, h := m.siteOf(domain)
	switch {
	case h != nil:
		hosts, _ := m.Store.SiteHosts(site.ID)
		return hostNames(site, hosts, h.Host)
	case site != nil:
		return m.dnsNames(site)
	}
	return []string{domain, "www." + domain}
}

func (ch CFChange) same() bool {
	return len(ch.Old) == 1 && len(ch.New) == 1 && ch.Old[0].Type == ch.New[0].Type && ch.Old[0].Content == ch.New[0].Content
}

// recText is a list of records in one line.
func recText(l []cloudflare.Record) string {
	var out []string
	for _, r := range l {
		out = append(out, r.Type+" "+r.Content)
	}
	return strings.Join(out, ", ")
}

func (ch CFChange) From() string { return recText(ch.Old) }
func (ch CFChange) To() string   { return recText(ch.New) }

// planChanges works out how names come to lead to ip. Other records that
// follow one of them are tied to its old address, except those that hosted
// says are served here. With mailHere the mail records are left out: the
// panel publishes its own.
func planChanges(recs []cloudflare.Record, zone string, names []string, ip net.IP, hosted func(string) bool, mailHere bool) []CFChange {
	addr := map[string][]cloudflare.Record{}
	for _, r := range recs {
		if isAddr(r.Type) {
			addr[r.Name] = append(addr[r.Name], r)
		}
	}
	want := cloudflare.Record{Type: addrType(ip), Content: ip.String()}
	var out []CFChange
	moved := map[string]bool{}
	for _, n := range names {
		w := want
		w.Name = n
		ch := CFChange{Name: n, Old: addr[n], New: []cloudflare.Record{w}, Here: true}
		if len(ch.Old) > 0 && !ch.same() {
			moved[n] = true
		}
		out = append(out, ch)
	}
	// oldOf is where a moved name really led: www is often a CNAME to the
	// domain itself.
	oldOf := func(n string) []cloudflare.Record {
		for range 5 {
			l := addr[n]
			if len(l) == 1 && l[0].Type == "CNAME" && moved[l[0].Content] {
				n = l[0].Content
				continue
			}
			return l
		}
		return nil
	}
	stay := func(r cloudflare.Record, at string) CFChange {
		ch := CFChange{Name: r.Name, Old: []cloudflare.Record{r}}
		for _, o := range oldOf(at) {
			ch.New = append(ch.New, cloudflare.Record{Type: o.Type, Name: r.Name, Content: o.Content, TTL: r.TTL, Proxied: r.Proxied, Comment: r.Comment})
		}
		return ch
	}
	pinned := map[string]CFChange{}
	for _, r := range recs {
		if r.Type != "CNAME" || slices.Contains(names, r.Name) || !moved[r.Content] || hosted(r.Name) {
			continue
		}
		if mailHere && r.Name == "mail."+zone {
			continue
		}
		if ch := stay(r, r.Content); len(ch.New) > 0 {
			out = append(out, ch)
			pinned[r.Name] = ch
		}
	}
	if mailHere {
		return out
	}
	// Mail delivered to the domain itself needs a name of its own.
	var mx []cloudflare.Record
	for _, r := range recs {
		if r.Type == "MX" && moved[r.Content] {
			mx = append(mx, r)
		}
	}
	if len(mx) == 0 {
		return out
	}
	old := oldOf(mx[0].Content)
	if len(old) == 0 || old[0].Type == "CNAME" {
		return out // an MX can't lead to a CNAME; the page warns
	}
	host := ""
	for _, n := range []string{"mail." + zone, "mail-vechi." + zone, "mail-vechi2." + zone} {
		now := addr[n]
		if ch, ok := pinned[n]; ok {
			now = ch.New
		}
		if len(now) > 0 && !(now[0].Type == old[0].Type && now[0].Content == old[0].Content && !now[0].Proxied) {
			continue // leads elsewhere, or through the web-only proxy
		}
		host = n
		if len(now) == 0 {
			ch := CFChange{Name: n}
			for _, o := range old {
				ch.New = append(ch.New, cloudflare.Record{Type: o.Type, Name: n, Content: o.Content, TTL: dnszone.AutoTTL, Comment: cloudflare.UserMarker})
			}
			out = append(out, ch)
		}
		break
	}
	if host == "" {
		return out
	}
	for _, r := range mx {
		n := r
		n.Content = host
		out = append(out, CFChange{Name: r.Name, Old: []cloudflare.Record{r}, New: []cloudflare.Record{n}})
	}
	return out
}

// ImportOpts are the choices for one domain.
type ImportOpts struct {
	Kind    string // of a new site: php, static
	Proxied bool
	Subs    []string // subdomains that move too, each to a folder of the site
	Mail    bool     // move the mail here
	NoDNS   bool     // only make the site; the DNS stays as it is
}

// ImportZone brings a domain of the Cloudflare account into the panel. The
// site's ID is returned even when something later failed.
func (m *Manager) ImportZone(ctx context.Context, zoneID string, o ImportOpts) (int64, error) {
	c, err := m.cfAPI()
	if err != nil {
		return 0, err
	}
	ip, err := m.serverIP()
	if err != nil && !o.NoDNS {
		return 0, err
	}
	z, err := m.zoneByID(ctx, c, zoneID)
	if err != nil {
		return 0, err
	}
	site, host := m.siteOf(z.Name)
	if site == nil {
		if o.Kind != "static" {
			o.Kind = "php"
		}
		if site, err = m.Create(ctx, CreateOpts{Domain: z.Name, Kind: o.Kind}); site == nil {
			return 0, err
		} else if err != nil {
			return site.ID, err
		}
	}
	if o.NoDNS {
		return site.ID, nil
	}
	mailHere := host == nil && m.MailOn() && (o.Mail || m.Store.MailEnabled(site.ID))
	names := m.zoneNames(z.Name)
	taking := slices.Clone(names)
	for _, s := range o.Subs {
		if d, err := validate.Domain(s); err == nil && under(d, z.Name) && !m.hosted(d) && !slices.Contains(taking, d) {
			taking = append(taking, d)
		}
	}
	if err := m.takeNames(ctx, c, z, site, taking, ip, o.Proxied, mailHere); err != nil {
		return site.ID, fmt.Errorf("DNS: %w", err)
	}
	if host == nil {
		err = m.SyncDNS(ctx, site.ID, o.Proxied)
	} else {
		err = m.linkHost(ctx, site, host, o.Proxied)
	}
	if err != nil {
		return site.ID, fmt.Errorf("DNS: %w", err)
	}
	var problems []string
	for _, s := range taking[len(names):] {
		if _, err := m.AddHost(ctx, site.ID, s, true); err != nil {
			problems = append(problems, s+": "+err.Error())
		}
	}
	if mailHere {
		if err := m.takeMail(ctx, site.ID); err != nil {
			problems = append(problems, "e-mail: "+err.Error())
		}
	}
	if o.Proxied {
		if err := m.fixSSLMode(ctx, c, z.ID); err != nil {
			problems = append(problems, err.Error())
		}
	}
	m.sslSoon(z.Name)
	if len(problems) > 0 {
		return site.ID, errors.New(strings.Join(problems, "; "))
	}
	return site.ID, nil
}

// linkHost connects a site's further domain to its zone.
func (m *Manager) linkHost(ctx context.Context, site *store.Site, h *store.SiteHost, proxied bool) error {
	hosts, err := m.Store.SiteHosts(site.ID)
	if err != nil {
		return err
	}
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	if err := m.syncHostDNS(ctx, site, hosts, h, proxied); err != nil {
		return err
	}
	res, err := m.syncSiteLocked(ctx, site.ID)
	return errors.Join(err, res.err())
}

// takeMail moves a domain's mail to this server.
func (m *Manager) takeMail(ctx context.Context, siteID int64) error {
	if !m.Store.MailEnabled(siteID) {
		if err := m.EnableMail(ctx, siteID); err != nil {
			if !m.Store.MailEnabled(siteID) {
				return err
			}
			// Only the DNS failed, over an old record: replaced below.
			log.Printf("import e-mail: %v", err)
		}
	}
	if _, err := m.SyncSiteCF(ctx, siteID); err != nil {
		return err
	}
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	recs, err := m.MailRecords(site)
	if err != nil {
		return err
	}
	rel, err := m.Store.ReleasedDNS(siteID)
	if err != nil {
		return err
	}
	keys := []string{"auto:addr " + ols.WebmailHost(site.Domain)}
	for _, r := range recs {
		keys = append(keys, autoKey(r.Type, r.Name, r.Content))
	}
	for _, key := range keys {
		if rel[key] {
			if err := m.RestoreAutoDNS(ctx, siteID, key); err != nil {
				return err
			}
		}
	}
	return nil
}

// takeNames makes names lead to ip in Cloudflare, whatever is there now.
func (m *Manager) takeNames(ctx context.Context, c CFAPI, z cloudflare.Zone, site *store.Site, names []string, ip net.IP, proxied, mailHere bool) error {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	recs, err := c.ListRecords(ctx, z.ID)
	if err != nil {
		return err
	}
	if err := m.saveBefore(z, recs); err != nil {
		return err
	}
	changes := planChanges(recs, z.Name, names, ip, m.hosted, mailHere)
	// What only followed the domain is tied to its old address first.
	slices.SortStableFunc(changes, func(a, b CFChange) int {
		switch {
		case a.Here == b.Here:
			return 0
		case a.Here:
			return 1
		}
		return -1
	})
	for _, ch := range changes {
		if ch.Here {
			err = m.takeName(ctx, c, z.ID, site.ID, ch, ip, proxied)
		} else {
			err = replaceRecords(ctx, c, z.ID, ch)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", ch.Name, err)
		}
	}
	return nil
}

// takeName points one name at ip and forgets what the panel knew of its
// records before. m.cfMu must be held.
func (m *Manager) takeName(ctx context.Context, c CFAPI, zone string, siteID int64, ch CFChange, ip net.IP, proxied bool) error {
	var gone []cloudflare.Record
	kept := false
	for _, r := range ch.Old {
		if r.Type == addrType(ip) && !kept {
			kept = true // changed in place
			continue
		}
		if err := c.DeleteRecord(ctx, zone, r.ID); err != nil {
			return putBack(ctx, c, zone, gone, err)
		}
		gone = append(gone, r)
	}
	if err := c.Upsert(ctx, zone, addrType(ip), ch.Name, ip.String(), proxied); err != nil {
		return putBack(ctx, c, zone, gone, err)
	}
	list, err := m.Store.DNSRecords(siteID)
	if err != nil {
		return err
	}
	for _, r := range list {
		if r.Name == ch.Name && isAddr(r.Type) {
			if err := errors.Join(m.Store.DeleteDNSRecord(siteID, r.ID), m.Store.DeleteDNSLink(siteID, recKey(r.ID))); err != nil {
				return err
			}
		}
	}
	return m.Store.SetReleasedDNS(siteID, "auto:addr "+ch.Name, false)
}

// replaceRecords puts New in place of Old. A CNAME can't share its name, so
// it goes first; if the new ones are refused it comes back.
func replaceRecords(ctx context.Context, c CFAPI, zone string, ch CFChange) error {
	if len(ch.Old) == 1 && len(ch.New) == 1 && ch.Old[0].Type == ch.New[0].Type {
		r := ch.New[0]
		r.Comment = "" // the record stays whose it was
		_, err := c.PatchRecord(ctx, zone, ch.Old[0].ID, r)
		return err
	}
	var gone []cloudflare.Record
	for _, r := range ch.Old {
		if err := c.DeleteRecord(ctx, zone, r.ID); err != nil {
			return putBack(ctx, c, zone, gone, err)
		}
		gone = append(gone, r)
	}
	for i, r := range ch.New {
		if _, err := c.CreateRecord(ctx, zone, r); err != nil {
			if i > 0 {
				return err // the name works already, with fewer addresses
			}
			return putBack(ctx, c, zone, gone, err)
		}
	}
	return nil
}

func putBack(ctx context.Context, c CFAPI, zone string, gone []cloudflare.Record, cause error) error {
	for _, r := range gone {
		if _, err := c.CreateRecord(ctx, zone, r); err != nil {
			log.Printf("DNS Cloudflare: %s %s %s nu a putut fi pusă la loc: %v", r.Type, r.Name, r.Content, err)
			cause = errors.Join(cause, fmt.Errorf("%s %s %s a fost ștearsă și nu a putut fi pusă la loc", r.Type, r.Name, r.Content))
		}
	}
	return cause
}

// The records of a zone as they were before its first import.
type cfBefore struct {
	Zone string
	At   time.Time
	Recs []cloudflare.Record
}

func beforeKey(zone string) string { return "cf_before:" + zone }

func (m *Manager) saveBefore(z cloudflare.Zone, recs []cloudflare.Record) error {
	if m.Store.Setting(beforeKey(z.ID)) != "" {
		return nil
	}
	b, err := json.Marshal(cfBefore{z.Name, time.Now(), recs})
	if err != nil {
		return err
	}
	return m.Store.SetSetting(beforeKey(z.ID), string(b))
}

// CFBefore is a zone's records before the import, in the format Cloudflare
// imports ("" = never imported).
func (m *Manager) CFBefore(zoneID string) (name, text string) {
	var b cfBefore
	if json.Unmarshal([]byte(m.Store.Setting(beforeKey(zoneID))), &b) != nil || b.Zone == "" {
		return "", ""
	}
	var out strings.Builder
	fmt.Fprintf(&out, ";; %s, înregistrările DNS dinaintea importului din %s\n", b.Zone, b.At.Format("2006-01-02 15:04"))
	for _, r := range b.Recs {
		content := r.Content
		prio := 0
		if r.Priority != nil {
			prio = *r.Priority
		}
		switch r.Type {
		case "TXT":
			content = dnszone.QuoteTXT(content)
		case "CNAME", "NS":
			content += "."
		case "MX", "SRV":
			content = fmt.Sprintf("%d %s.", prio, content)
		}
		fmt.Fprintf(&out, "%s.\t%d\tIN\t%s\t%s", r.Name, r.TTL, r.Type, content)
		if r.Proxied {
			out.WriteString(" ; cf_tags=cf-proxied:true")
		}
		out.WriteByte('\n')
	}
	return b.Zone, out.String()
}
