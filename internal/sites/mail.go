package sites

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/mail"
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
			mb = append(mb, mail.Mailbox{Address: b.Local + "@" + d, Hash: b.Hash, QuotaMB: b.QuotaMB})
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
	return m.Mail.Write(list, mb, al)
}

// WriteMail is called at startup so the files always match the store.
func (m *Manager) WriteMail() error { return m.writeMail() }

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
	m.syncLocalDNSLogged()
	if site.CFZone != "" {
		if _, err := m.SyncMailDNS(ctx, siteID); err != nil {
			return fmt.Errorf("e-mail activat, dar DNS: %w", err)
		}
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
	m.syncLocalDNSLogged()
	if site.CFZone != "" {
		if err := m.removeMailDNS(ctx, site); err != nil {
			log.Printf("DNS e-mail %s: %v", site.Domain, err)
		}
	}
	_ = m.Mail.RemoveDomain(site.Domain)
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

func (m *Manager) AddMailbox(siteID int64, local, password string, quotaMB int) error {
	site, err := m.mailSite(siteID)
	if err != nil {
		return err
	}
	local = strings.ToLower(strings.TrimSpace(local))
	if err := mail.ValidLocal(local); err != nil {
		return err
	}
	if quotaMB < 0 || quotaMB > 1<<20 {
		return errors.New("cota invalidă")
	}
	hash, err := mailPassword(password)
	if err != nil {
		return err
	}
	if err := m.Mail.PrepareMailbox(local + "@" + site.Domain); err != nil {
		return fmt.Errorf("director căsuță: %w", err)
	}
	if err := m.Store.CreateMailbox(&store.Mailbox{SiteID: siteID, Local: local, Hash: hash, QuotaMB: quotaMB}); err != nil {
		return err
	}
	return m.writeMail()
}

// UpdateMailbox changes the quota and, when password is not empty, the password.
func (m *Manager) UpdateMailbox(siteID, id int64, password string, quotaMB int) error {
	if _, err := m.mailSite(siteID); err != nil {
		return err
	}
	b, err := m.Store.Mailbox(siteID, id)
	if err != nil {
		return err
	}
	if quotaMB < 0 || quotaMB > 1<<20 {
		return errors.New("cota invalidă")
	}
	b.QuotaMB = quotaMB
	if password != "" {
		if b.Hash, err = mailPassword(password); err != nil {
			return err
		}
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
	var list []string
	for _, d := range strings.FieldsFunc(strings.ToLower(dest), func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' }) {
		if err := mail.ValidAddress(d); err != nil {
			return err
		}
		list = append(list, d)
	}
	if len(list) == 0 || len(list) > 20 {
		return errors.New("între 1 și 20 de destinații")
	}
	if err := m.Store.CreateMailAlias(&store.MailAlias{SiteID: siteID, Local: local, Dest: strings.Join(list, ",")}); err != nil {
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
	spf := BuildSPF(m.MailHost, m.PublicIP(), incs)
	return []MailRecord{
		{Type: "MX", Name: site.Domain, Content: m.MailHost, Priority: 10},
		{Type: "TXT", Name: site.Domain, Content: spf},
		{Type: "TXT", Name: m.Mail.DKIMSelector() + "._domainkey." + site.Domain, Content: dkim},
		{Type: "TXT", Name: "_dmarc." + site.Domain, Content: "v=DMARC1; p=quarantine; adkim=r; aspf=r"},
	}, nil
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
	recs, err := m.MailRecords(site)
	if err != nil {
		return nil, err
	}
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	released, err := m.Store.ReleasedDNS(siteID)
	if err != nil {
		return nil, err
	}
	for i, r := range recs {
		if released[autoKey(r.Type, r.Name, r.Content)] {
			recs[i].Status = "modificată în Cloudflare, lăsată neschimbată"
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
// one, or the self-signed fallback). Called after issuing and on renewal.
func (m *Manager) SyncMailTLS() error {
	if m.Mail == nil {
		return nil
	}
	cert, key := m.OLS.DefaultCert, m.OLS.DefaultKey
	if m.OLS.PanelHasCert() {
		cert, key = m.OLS.CertPaths(m.OLS.PanelHost)
	}
	return m.Mail.SyncTLS(cert, key)
}
