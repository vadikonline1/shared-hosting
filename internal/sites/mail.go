package sites

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

var ErrMailOff = errors.New("serverul de e-mail nu e instalat (install.sh fără --no-mail)")

// MailOn reports whether the mail server is installed.
func (m *Manager) MailOn() bool { return m.Mail != nil }

// writeMail regenerates the Exim/Dovecot files from the store.
func (m *Manager) writeMail() error {
	if m.Mail == nil {
		return nil
	}
	ids, err := m.Store.MailSiteIDs()
	if err != nil {
		return err
	}
	domains := map[int64]string{}
	var list []string
	for _, id := range ids {
		s, err := m.Store.Site(id)
		if err != nil {
			continue
		}
		domains[id] = s.Domain
		list = append(list, s.Domain)
	}
	boxes, err := m.Store.Mailboxes(0)
	if err != nil {
		return err
	}
	var mb []mail.Mailbox
	for _, b := range boxes {
		if d, ok := domains[b.SiteID]; ok {
			mb = append(mb, mail.Mailbox{Address: b.Local + "@" + d, Hash: b.Hash, QuotaMB: b.QuotaMB,
				SendOnly: b.SendOnly, KeepCopy: b.KeepCopy, Forward: splitList(b.Forward), Cc: splitList(b.Cc), Bcc: splitList(b.Bcc)})
		}
	}
	aliases, err := m.Store.MailAliases(0)
	if err != nil {
		return err
	}
	var al []mail.Alias
	for _, a := range aliases {
		if d, ok := domains[a.SiteID]; ok {
			al = append(al, mail.Alias{Address: a.Local + "@" + d, Dest: strings.Split(a.Dest, ",")})
		}
	}
	if err := m.Mail.Write(list, mb, al); err != nil {
		return err
	}
	return m.pruneWebmail(mb)
}

// WriteMail is called at startup so the files always match the store.
func (m *Manager) WriteMail() error {
	if m.Mail != nil && m.Mail.Host != "" {
		if _, err := m.Mail.GenerateDKIM(m.Mail.Host); err != nil {
			log.Printf("DKIM %s: %v", m.Mail.Host, err)
		}
	}
	return m.writeMail()
}

// EnableMail turns a site's domain into a mail domain with its own DKIM key.
// With Cloudflare, the MX/SPF/DKIM/DMARC records are published right away.
func (m *Manager) EnableMail(ctx context.Context, siteID int64) error {
	if m.Mail == nil {
		return ErrMailOff
	}
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if err := m.Services.Ensure(ctx, "mail", 60*time.Second); err != nil {
		return err
	}
	if _, err := m.Mail.GenerateDKIM(site.Domain); err != nil {
		return err
	}
	if err := m.Store.EnableMail(siteID); err != nil {
		return err
	}
	if err := m.writeMail(); err != nil {
		return err
	}
	// webmail.<domain>, and local DNS.
	if err := m.Apply(); err != nil {
		return err
	}
	defer m.sslSoon(site.Domain) // the certificate should cover mail.<domain>
	if site.CFZone != "" {
		if _, err := m.SyncMailDNS(ctx, siteID); err != nil {
			return fmt.Errorf("e-mail activat, dar DNS: %w", err)
		}
	} else if err := m.ensureMailHost(ctx, site); err != nil {
		log.Printf("DNS %s: %v", mail.Host(site.Domain), err)
	}
	return nil
}

// DisableMail is only allowed once the domain has no mailboxes and aliases,
// so mail is never deleted as a side effect.
func (m *Manager) DisableMail(ctx context.Context, siteID int64) error {
	if m.Mail == nil {
		return ErrMailOff
	}
	boxes, _ := m.Store.Mailboxes(siteID)
	aliases, _ := m.Store.MailAliases(siteID)
	if len(boxes)+len(aliases) > 0 {
		return errors.New("șterge mai întâi căsuțele și aliasurile")
	}
	return m.removeMail(ctx, siteID)
}

func (m *Manager) removeMail(ctx context.Context, siteID int64) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if err := m.Store.DisableMail(siteID); err != nil {
		return err
	}
	if err := m.writeMail(); err != nil {
		return err
	}
	if err := m.Apply(); err != nil { // webmail.<domain> and local DNS
		return err
	}
	if err := m.SyncMailTLS(); err != nil {
		log.Printf("certificat e-mail: %v", err)
	}
	if site.CFZone != "" {
		if err := m.removeMailDNS(ctx, site); err != nil {
			log.Printf("DNS e-mail %s: %v", site.Domain, err)
		}
	} else if zone, c := m.unlinkedZone(ctx, site); zone != "" {
		if err := c.DeleteOwnedTypes(ctx, zone, mail.Host(site.Domain), "A", "AAAA"); err != nil {
			log.Printf("DNS e-mail %s: %v", site.Domain, err)
		}
	}
	_ = m.Mail.RemoveDomain(site.Domain)
	if site.Domain == m.Mail.Host {
		return nil // the server still signs with it
	}
	return m.Mail.RemoveDKIM(site.Domain)
}

// deleteSiteMail runs before a site is deleted: removes stored mail too.
func (m *Manager) deleteSiteMail(ctx context.Context, site *store.Site) {
	if m.Mail == nil || !m.Store.MailEnabled(site.ID) {
		return
	}
	boxes, _ := m.Store.Mailboxes(site.ID)
	for _, b := range boxes {
		_ = m.Store.DeleteMailbox(site.ID, b.ID)
		if err := m.Mail.RemoveMailbox(b.Local + "@" + site.Domain); err != nil {
			log.Printf("ștergere căsuță %s@%s: %v", b.Local, site.Domain, err)
		}
	}
	aliases, _ := m.Store.MailAliases(site.ID)
	for _, a := range aliases {
		_ = m.Store.DeleteMailAlias(site.ID, a.ID)
	}
	if err := m.removeMail(ctx, site.ID); err != nil {
		log.Printf("e-mail %s: %v", site.Domain, err)
	}
}

func mailPassword(pw string) (string, error) {
	if len(pw) < 10 {
		return "", errors.New("parola trebuie să aibă cel puțin 10 caractere")
	}
	if strings.ContainsAny(pw, "\r\n\x00") {
		return "", errors.New("parola conține caractere nepermise")
	}
	return mail.HashPassword(pw)
}

func (m *Manager) mailSite(siteID int64) (*store.Site, error) {
	if m.Mail == nil {
		return nil, ErrMailOff
	}
	if !m.Store.MailEnabled(siteID) {
		return nil, errors.New("e-mailul nu e activat pentru acest site")
	}
	return m.Store.Site(siteID)
}

// MailboxOpts are the settings of a mailbox. The address lists are separated
// by commas, spaces or new lines.
type MailboxOpts struct {
	Password string // "" = unchanged (UpdateMailbox)
	QuotaMB  int
	SendOnly bool   // it can send, mail to it is refused
	Forward  string // incoming mail goes there
	KeepCopy bool   // and stays in the mailbox too
	Cc, Bcc  string // get a copy of everything it sends
}

// maxCopies is how many addresses each list of a mailbox may have.
const maxCopies = 10

// apply checks the options and puts them in b (own is its address).
func (o MailboxOpts) apply(b *store.Mailbox, own string) error {
	if o.QuotaMB < 0 || o.QuotaMB > 1<<20 {
		return errors.New("cota invalidă")
	}
	if o.SendOnly {
		o.Forward = "" // nothing comes in
	}
	for _, l := range []struct {
		what, in string
		out      *string
	}{{"redirecționare", o.Forward, &b.Forward}, {"CC", o.Cc, &b.Cc}, {"BCC", o.Bcc, &b.Bcc}} {
		list, err := addressList(l.in)
		if err != nil {
			return fmt.Errorf("%s: %w", l.what, err)
		}
		if len(list) > maxCopies {
			return fmt.Errorf("%s: cel mult %d adrese", l.what, maxCopies)
		}
		if slices.Contains(list, own) {
			return fmt.Errorf("%s: %s este chiar adresa căsuței", l.what, own)
		}
		*l.out = strings.Join(list, ",")
	}
	b.QuotaMB, b.SendOnly, b.KeepCopy = o.QuotaMB, o.SendOnly, o.KeepCopy
	if o.Password != "" {
		var err error
		if b.Hash, err = mailPassword(o.Password); err != nil {
			return err
		}
	}
	return nil
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// addressList reads addresses separated by commas, semicolons or spaces.
func addressList(s string) ([]string, error) {
	var out []string
	for _, a := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return strings.ContainsRune(",;\n\r\t ", r) }) {
		if err := mail.ValidAddress(a); err != nil {
			return nil, err
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// AddMailbox creates a mailbox and returns its address.
func (m *Manager) AddMailbox(siteID int64, local string, o MailboxOpts) (string, error) {
	site, err := m.mailSite(siteID)
	if err != nil {
		return "", err
	}
	local = strings.ToLower(strings.TrimSpace(local))
	if err := mail.ValidLocal(local); err != nil {
		return "", err
	}
	if o.Password == "" {
		return "", errors.New("lipsește parola")
	}
	b := &store.Mailbox{SiteID: siteID, Local: local}
	addr := local + "@" + site.Domain
	if err := o.apply(b, addr); err != nil {
		return "", err
	}
	if err := m.Mail.PrepareMailbox(addr); err != nil {
		return "", fmt.Errorf("director căsuță: %w", err)
	}
	if err := m.Store.CreateMailbox(b); err != nil {
		return "", err
	}
	return addr, m.writeMail()
}

// UpdateMailbox changes the settings of a mailbox.
func (m *Manager) UpdateMailbox(siteID, id int64, o MailboxOpts) error {
	site, err := m.mailSite(siteID)
	if err != nil {
		return err
	}
	b, err := m.Store.Mailbox(siteID, id)
	if err != nil {
		return err
	}
	if err := o.apply(b, b.Local+"@"+site.Domain); err != nil {
		return err
	}
	if err := m.Store.UpdateMailbox(b); err != nil {
		return err
	}
	return m.writeMail()
}

// SetMailboxPassword changes only the password.
func (m *Manager) SetMailboxPassword(siteID, id int64, password string) error {
	if _, err := m.mailSite(siteID); err != nil {
		return err
	}
	b, err := m.Store.Mailbox(siteID, id)
	if err != nil {
		return err
	}
	if b.Hash, err = mailPassword(password); err != nil {
		return err
	}
	if err := m.Store.UpdateMailbox(b); err != nil {
		return err
	}
	return m.writeMail()
}

// DeleteMailbox removes the account and its stored mail.
func (m *Manager) DeleteMailbox(siteID, id int64) error {
	site, err := m.mailSite(siteID)
	if err != nil {
		return err
	}
	b, err := m.Store.Mailbox(siteID, id)
	if err != nil {
		return err
	}
	if err := m.Store.DeleteMailbox(siteID, id); err != nil {
		return err
	}
	if err := m.writeMail(); err != nil {
		return err
	}
	return m.Mail.RemoveMailbox(b.Local + "@" + site.Domain)
}

// MailboxUsage returns the bytes stored by a mailbox.
func (m *Manager) MailboxUsage(site *store.Site, local string) int64 {
	if m.Mail == nil {
		return 0
	}
	return m.Mail.Usage(local + "@" + site.Domain)
}

// AddMailAlias forwards local@domain to one or more addresses (comma or
// newline separated), here or elsewhere.
func (m *Manager) AddMailAlias(siteID int64, local, dest string) error {
	if _, err := m.mailSite(siteID); err != nil {
		return err
	}
	local = strings.ToLower(strings.TrimSpace(local))
	if err := mail.ValidLocal(local); err != nil {
		return err
	}
	list, err := aliasDest(dest)
	if err != nil {
		return err
	}
	if err := m.Store.CreateMailAlias(&store.MailAlias{SiteID: siteID, Local: local, Dest: list}); err != nil {
		return err
	}
	return m.writeMail()
}

func aliasDest(dest string) (string, error) {
	list, err := addressList(dest)
	if err == nil && (len(list) == 0 || len(list) > 20) {
		err = errors.New("între 1 și 20 de destinații")
	}
	return strings.Join(list, ","), err
}

// UpdateMailAlias changes where an alias sends.
func (m *Manager) UpdateMailAlias(siteID, id int64, dest string) error {
	if _, err := m.mailSite(siteID); err != nil {
		return err
	}
	list, err := aliasDest(dest)
	if err != nil {
		return err
	}
	if err := m.Store.UpdateMailAlias(&store.MailAlias{ID: id, SiteID: siteID, Dest: list}); err != nil {
		return err
	}
	return m.writeMail()
}

func (m *Manager) DeleteMailAlias(siteID, id int64) error {
	if _, err := m.mailSite(siteID); err != nil {
		return err
	}
	if err := m.Store.DeleteMailAlias(siteID, id); err != nil {
		return err
	}
	return m.writeMail()
}

// MailRecord is a DNS record the domain needs for mail.
type MailRecord struct {
	Type, Name, Content string
	Priority            int
	Status              string // after SyncMailDNS: "ok" or why it was skipped
}

// mxHost is the name mail for a site's domain is delivered to: mail.<domain>,
// or the server's own name when that one isn't sure to lead here.
func (m *Manager) mxHost(site *store.Site) string {
	host := mail.Host(site.Domain)
	if net.ParseIP(m.PublicIP()) == nil {
		return m.MailHost
	}
	if released, err := m.Store.ReleasedDNS(site.ID); err != nil || released[mailHostKey(site)] {
		return m.MailHost // left to what is in Cloudflare
	}
	if owners, err := m.cfOwners(); err != nil || owners[host] != 0 && owners[host] != site.ID {
		return m.MailHost // another site's, maybe behind the web-only proxy
	}
	return host
}

// noteMailHost leaves mail.<domain> to Cloudflare when somebody else's record
// is there, as the sync would, but before the MX is published.
func (m *Manager) noteMailHost(ctx context.Context, c DNSProvider, site *store.Site) error {
	key, host, ip := mailHostKey(site), mail.Host(site.Domain), net.ParseIP(m.PublicIP())
	links, err := m.Store.DNSLinks(site.ID)
	if err != nil {
		return err
	}
	if _, ok := links[key]; ok || ip == nil || m.hosted(host) {
		return nil
	}
	list, err := c.ListRecords(ctx, site.CFZone)
	if err != nil {
		return err
	}
	foreign := false
	for _, r := range list {
		if r.Name != host || !isAddr(r.Type) {
			continue
		}
		if r.Content == ip.String() || r.Comment == cloudflare.Marker {
			return nil
		}
		foreign = true
	}
	if !foreign {
		return nil
	}
	if err := m.Store.SetReleasedDNS(site.ID, key, true); err != nil {
		return err
	}
	m.syncLocalDNSOnly()
	return nil
}

// MailRecords lists the records to publish for a site's mail domain.
func (m *Manager) MailRecords(site *store.Site) ([]MailRecord, error) {
	if m.Mail == nil {
		return nil, ErrMailOff
	}
	dkim, err := m.Mail.DKIMRecord(site.Domain)
	if err != nil {
		return nil, err
	}
	incs, _ := ParseSPFIncludes(site.SPFInclude)
	mx := m.mxHost(site)
	spf := BuildSPF(mx, m.PublicIP(), incs)
	var recs []MailRecord
	if ip := net.ParseIP(m.PublicIP()); ip != nil && !m.hosted(mail.Host(site.Domain)) {
		recs = append(recs, MailRecord{Type: addrType(ip), Name: mail.Host(site.Domain), Content: ip.String()})
	}
	return append(recs, []MailRecord{
		{Type: "MX", Name: site.Domain, Content: mx, Priority: 10},
		{Type: "TXT", Name: site.Domain, Content: spf},
		{Type: "TXT", Name: m.Mail.DKIMSelector() + "._domainkey." + site.Domain, Content: dkim},
		{Type: "TXT", Name: "_dmarc." + site.Domain, Content: "v=DMARC1; p=quarantine; adkim=r; aspf=r"},
	}...), nil
}

// HostMailRecords are the SPF and DKIM of the server's own name, which its
// alerts and login links come from: without them Gmail refuses those. None
// when the name is a site with mail, which has its own.
func (m *Manager) HostMailRecords() ([]MailRecord, error) {
	if m.Mail == nil || m.Mail.Host == "" {
		return nil, nil
	}
	host, ip := m.Mail.Host, net.ParseIP(m.PublicIP())
	if ip == nil {
		return nil, nil
	}
	list, err := m.Store.Sites()
	if err != nil {
		return nil, err
	}
	for _, s := range list {
		if s.Domain == host && m.Store.MailEnabled(s.ID) {
			return nil, nil
		}
	}
	dkim, err := m.Mail.GenerateDKIM(host)
	if err != nil {
		return nil, err
	}
	mech := "ip4:"
	if ip.To4() == nil {
		mech = "ip6:"
	}
	return []MailRecord{
		{Type: "TXT", Name: host, Content: "v=spf1 " + mech + ip.String() + " ~all"},
		{Type: "TXT", Name: m.Mail.DKIMSelector() + "._domainkey." + host, Content: dkim},
	}, nil
}

// hostMailIn are those records when they belong to the part of a zone that
// starts at origin.
func (m *Manager) hostMailIn(origin string) ([]MailRecord, error) {
	if m.Mail == nil || m.Mail.Host != origin && !under(m.Mail.Host, origin) {
		return nil, nil
	}
	owners, err := m.cfOwners()
	if err != nil || originOf(owners, m.Mail.Host) != origin {
		return nil, err
	}
	return m.HostMailRecords()
}

// ensureHostMail publishes them when the name's zone is in Cloudflare but no
// site here is linked to it. A linked site gets them from the sync. Records
// somebody else made there stay.
func (m *Manager) ensureHostMail(ctx context.Context) error {
	if m.Mail == nil || m.Mail.Host == "" || m.Store.Setting(SettingCFToken) == "" {
		return nil
	}
	recs, err := m.HostMailRecords()
	if err != nil || len(recs) == 0 {
		return err
	}
	owners, err := m.cfOwners()
	if err != nil {
		return err
	}
	if origin := originOf(owners, m.Mail.Host); origin != "" {
		site, err := m.Store.Site(owners[origin])
		if err != nil {
			return err
		}
		targets, err := m.cfTargets(site)
		if err != nil || slices.ContainsFunc(targets, func(t cfTarget) bool { return t.origin == origin }) {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := m.dns()
	if err != nil {
		return err
	}
	zone, _, err := c.ZoneFor(ctx, m.Mail.Host)
	if err != nil {
		return nil // not in this account
	}
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	list, err := c.ListRecords(ctx, zone)
	if err != nil {
		return err
	}
	for _, r := range recs {
		there := slices.ContainsFunc(list, func(e cloudflare.Record) bool {
			return e.Name == r.Name && autoKind(e.Type, fromCF(e).Content) == autoKind(r.Type, r.Content) &&
				(e.Comment != cloudflare.Marker || fromCF(e).Content == r.Content)
		})
		if there {
			continue
		}
		if err := c.Ensure(ctx, zone, cloudflare.Record{Type: r.Type, Name: r.Name, Content: r.Content}, recordKind(r)); err != nil && !errors.Is(err, cloudflare.ErrForeign) {
			return err
		}
	}
	return nil
}

func recordKind(r MailRecord) func(cloudflare.Record) bool {
	if r.Type != "TXT" {
		return nil
	}
	for _, p := range []string{"v=spf1", "v=DKIM1", "v=DMARC1"} {
		if strings.HasPrefix(r.Content, p) {
			return func(e cloudflare.Record) bool {
				return strings.HasPrefix(strings.Trim(e.Content, `"`), p)
			}
		}
	}
	return nil
}

// unlinkedZone is the Cloudflare zone of a site that isn't linked to it,
// when the token reaches it ("" = none).
func (m *Manager) unlinkedZone(ctx context.Context, site *store.Site) (string, DNSProvider) {
	if site.CFZone != "" || m.Store.Setting(SettingCFToken) == "" {
		return "", nil
	}
	c, err := m.dns()
	if err != nil {
		return "", nil
	}
	zone, _, err := c.ZoneFor(ctx, site.Domain)
	if err != nil {
		return "", nil
	}
	return zone, c
}

// ensureMailHost makes the record of mail.<domain> for a site that isn't
// linked to Cloudflare although its zone is there. A linked one gets it from
// the sync. Any record already at that name stays.
func (m *Manager) ensureMailHost(ctx context.Context, site *store.Site) error {
	host, ip := mail.Host(site.Domain), net.ParseIP(m.PublicIP())
	if ip == nil || m.hosted(host) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	zone, c := m.unlinkedZone(ctx, site)
	if zone == "" {
		return nil
	}
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	list, err := c.ListRecords(ctx, zone)
	if err != nil {
		return err
	}
	for _, r := range list {
		if r.Name == host && isAddr(r.Type) && (r.Comment != cloudflare.Marker || r.Content == ip.String()) {
			return nil
		}
	}
	return c.Ensure(ctx, zone, cloudflare.Record{Type: addrType(ip), Name: host, Content: ip.String()}, nil)
}

// ensureMailHosts does it for every site with mail: a domain may reach
// Cloudflare, or the token its zone, later.
func (m *Manager) ensureMailHosts(ctx context.Context) {
	if m.Mail == nil || m.Store.Setting(SettingCFToken) == "" {
		return
	}
	ids, _ := m.Store.MailSiteIDs()
	for _, id := range ids {
		if site, err := m.Store.Site(id); err == nil && ctx.Err() == nil {
			if err := m.ensureMailHost(ctx, site); err != nil {
				log.Printf("DNS %s: %v", mail.Host(site.Domain), err)
			}
		}
	}
}

// SyncMailDNS publishes the mail records in Cloudflare. Records hpanel did
// not create (another MX, an existing SPF) are left as they are and reported.
func (m *Manager) SyncMailDNS(ctx context.Context, siteID int64) ([]MailRecord, error) {
	site, err := m.mailSite(siteID)
	if err != nil {
		return nil, err
	}
	if site.CFZone == "" {
		return nil, errors.New("site-ul nu e legat de Cloudflare: sincronizează mai întâi DNS-ul site-ului")
	}
	c, err := m.dns()
	if err != nil {
		return nil, err
	}
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	if err := m.noteMailHost(ctx, c, site); err != nil {
		return nil, err
	}
	recs, err := m.MailRecords(site)
	if err != nil {
		return nil, err
	}
	released, err := m.Store.ReleasedDNS(siteID)
	if err != nil {
		return nil, err
	}
	for i, r := range recs {
		if released[autoKey(r.Type, r.Name, r.Content)] {
			recs[i].Status = "modificată de mână, lăsată neschimbată"
			continue
		}
		cr := cloudflare.Record{Type: r.Type, Name: r.Name, Content: r.Content}
		if r.Type == "MX" {
			p := r.Priority
			cr.Priority = &p
		}
		switch err := c.Ensure(ctx, site.CFZone, cr, recordKind(r)); {
		case err == nil:
			recs[i].Status = "ok"
		case errors.Is(err, cloudflare.ErrForeign):
			recs[i].Status = "există deja o înregistrare proprie, lăsată neschimbată"
		default:
			return recs, err
		}
	}
	res, err := m.syncSiteLocked(ctx, siteID) // ties them to the panel's
	return recs, errors.Join(err, res.err())
}

func (m *Manager) removeMailDNS(ctx context.Context, site *store.Site) error {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	links, err := m.Store.DNSLinks(site.ID)
	if err != nil {
		return err
	}
	for key := range links {
		if !strings.HasPrefix(key, "auto:") || strings.HasPrefix(key, "auto:addr ") {
			continue
		}
		// Synced: what isn't wanted any more goes.
		res, err := m.syncSiteLocked(ctx, site.ID)
		return errors.Join(err, res.err())
	}
	c, err := m.dns()
	if err != nil {
		return err
	}
	sel := "hpanel"
	if m.Mail != nil {
		sel = m.Mail.DKIMSelector()
	}
	for name, types := range map[string][]string{
		site.Domain:                        {"MX", "TXT"},
		mail.Host(site.Domain):             {"A", "AAAA"},
		sel + "._domainkey." + site.Domain: {"TXT"},
		"_dmarc." + site.Domain:            {"TXT"},
	} {
		if err := c.DeleteOwnedTypes(ctx, site.CFZone, name, types...); err != nil {
			return err
		}
	}
	return nil
}

// SyncMailTLS gives IMAP/SMTP the panel hostname's certificate (the issued
// one, or the self-signed fallback), and each mail.<domain> its site's.
// Called after issuing, on renewal and now and then.
func (m *Manager) SyncMailTLS() error {
	if m.Mail == nil {
		return nil
	}
	cert, key := m.OLS.DefaultCert, m.OLS.DefaultKey
	if m.OLS.PanelHasCert() {
		cert, key = m.OLS.CertPaths(m.OLS.PanelHost)
	}
	err := m.Mail.SyncTLS(cert, key)
	ids, e := m.Store.MailSiteIDs()
	if e != nil {
		return errors.Join(err, e)
	}
	var list []mail.NameCert
	for _, id := range ids {
		site, e := m.Store.Site(id)
		if e != nil {
			continue
		}
		if c, ok := m.mailCert(site.Domain); ok {
			list = append(list, c)
		}
	}
	return errors.Join(err, m.Mail.SyncNames(list))
}

// mailCert is the certificate good for mail.<domain>, if there is one.
func (m *Manager) mailCert(domain string) (mail.NameCert, bool) {
	host := mail.Host(domain)
	from := m.SharedCert(host) // the domain's, or one above it
	if from == "" {
		if from = host; !m.goodCert(from, host) { // mail.<domain> as a subdomain
			return mail.NameCert{}, false
		}
	}
	c := mail.NameCert{Domain: domain, Names: []string{host}}
	c.Cert, c.Key = m.OLS.CertPaths(from)
	if _, err := tls.LoadX509KeyPair(c.Cert, c.Key); err != nil {
		log.Printf("certificat e-mail %s: %v", host, err)
		return mail.NameCert{}, false
	}
	return c, true
}

func (m *Manager) goodCert(domain, host string) bool {
	info, err := ssl.Read(m.certFile(domain))
	return err == nil && info.Covers(host) && time.Now().Before(info.NotAfter)
}

// hosted reports whether a site, or a domain of one, has this name.
func (m *Manager) hosted(name string) bool {
	list, _ := m.Store.Sites()
	for _, s := range list {
		if s.Domain == name {
			return true
		}
	}
	all, _ := m.Store.AllSiteHosts()
	for _, hosts := range all {
		for _, h := range hosts {
			if h.Host == name {
				return true
			}
		}
	}
	return false
}

// ownWebmail reports whether webmail.<domain> answers for a site: with the
// panel aliases, or with mail on, unless the name is already a site.
func (m *Manager) ownWebmail(site *store.Site) bool {
	if m.OLS == nil || !m.OLS.WebmailOn() {
		return false
	}
	return site.PanelAlias || m.MailOn() && m.Store.MailEnabled(site.ID) && !m.hosted(ols.WebmailHost(site.Domain))
}

// MailClient is what a mail program needs to connect to a site's mailboxes.
type MailClient struct {
	Host    string // mail.<domain>, for IMAP, POP3 and SMTP
	Cert    bool   // the server has a certificate for it
	NoDNS   bool   // its DNS record is missing or leads elsewhere
	Webmail string // address of the webmail ("" = not installed)
}

type hostCheck struct {
	at  time.Time
	bad bool
}

// leadsElsewhere reports whether a name is known not to lead to this server.
// It doesn't wait for DNS: the answer is from up to 5 minutes ago, or false
// the first time.
func (m *Manager) leadsElsewhere(host string) bool {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if m.hostChecks == nil {
		m.hostChecks = map[string]hostCheck{}
	}
	c := m.hostChecks[host]
	if time.Since(c.at) > 5*time.Minute {
		m.hostChecks[host] = hostCheck{time.Now(), c.bad}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			addrs, err := m.lookup(ctx, host)
			var de *net.DNSError
			me := net.ParseIP(m.PublicIP())
			bad := err == nil && me != nil && !slices.ContainsFunc(addrs, func(a string) bool { return me.Equal(net.ParseIP(a)) }) || errors.As(err, &de) && de.IsNotFound
			m.stateMu.Lock()
			m.hostChecks[host] = hostCheck{time.Now(), bad}
			m.stateMu.Unlock()
		}()
	}
	return c.bad
}

// MailClient tells how to connect to a site's mailboxes.
func (m *Manager) MailClient(site *store.Site) MailClient {
	c := MailClient{Host: mail.Host(site.Domain)}
	c.NoDNS = m.leadsElsewhere(c.Host)
	_, c.Cert = m.mailCert(site.Domain)
	if m.OLS != nil && m.OLS.WebmailOn() {
		h := ols.WebmailHost(site.Domain)
		// The site's own once it surely works: its DNS record may be missing.
		if !site.PanelAlias && !(m.ownWebmail(site) && (m.goodCert(site.Domain, h) || m.SharedCert(h) != "")) {
			h = ols.WebmailHost(m.OLS.PanelHost)
		}
		c.Webmail = "https://" + h + "/"
	}
	return c
}
