package sites

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// A domain and its subdomains share one certificate, the domain's. Where the
// panel can write the domain's DNS (Cloudflare) it is a wildcard one, so new
// subdomains have HTTPS from the start; elsewhere it lists every subdomain
// and is issued again when one is added. A subdomain gets a certificate of
// its own only when the domain's cannot cover it.

// maxNames is how many names the authorities accept in one certificate.
const maxNames = 100

// certRoot is the domain of the site whose certificate should cover host.
func certRoot(site *store.Site, hosts []store.SiteHost, host string) string {
	if host == site.Domain || under(host, site.Domain) {
		return site.Domain
	}
	root := host
	for _, h := range hosts {
		if under(host, h.Host) && len(h.Host) < len(root) {
			root = h.Host
		}
	}
	return root
}

// SharedCert is the parent domain whose installed certificate is good for
// host too ("" = none). The parent may belong to another site.
func (m *Manager) SharedCert(host string) string {
	_, parent, _ := strings.Cut(host, ".")
	for strings.Contains(parent, ".") {
		cert, key := m.OLS.CertPaths(parent)
		if info, err := ssl.Read(cert); err == nil && info.Covers(host) && time.Now().Before(info.NotAfter) {
			if _, err := os.Stat(key); err == nil {
				return parent
			}
		}
		_, parent, _ = strings.Cut(parent, ".")
	}
	return ""
}

func hasWildcard(i *ssl.Info, domain string) bool {
	return i != nil && slices.Contains(i.Hosts, "*."+domain)
}

// uncovered are the names a certificate (nil = none) is not valid for.
func uncovered(i *ssl.Info, names []string) []string {
	var out []string
	for _, n := range names {
		if i == nil || !i.Covers(n) && !slices.Contains(i.Hosts, n) {
			out = append(out, n)
		}
	}
	return out
}

// certPlan is what the certificate of one domain of a site should cover.
type certPlan struct {
	root   string
	hostID int64    // 0 = the site's own domain
	base   []string // the domain with www and the panel aliases
	all    []string // base and the subdomains
	zone   string   // Cloudflare zone, when its DNS is managed there
	on     bool     // the domain is on HTTPS with this certificate
	cdn    bool     // its visitors come through Cloudflare's proxy
}

func (m *Manager) certPlan(site *store.Site, hosts []store.SiteHost, root string) certPlan {
	o := ols.Site{Domain: root}
	p := certPlan{root: root, base: ols.Hosts(o), cdn: site.CFProxied}
	if root == site.Domain {
		p.zone, p.on = site.CFZone, site.SSL
		if site.PanelAlias {
			p.base = append(p.base, ols.PanelHosts(o)...)
		}
		if m.ownWebmail(site) {
			p.base = append(p.base, ols.WebmailHost(root))
		}
		if h := mail.Host(root); m.MailOn() && m.Store.MailEnabled(site.ID) && !m.hosted(h) {
			p.base = append(p.base, h)
		}
	}
	p.all = slices.Clone(p.base)
	for _, h := range hosts {
		if h.Host == root {
			p.hostID, p.zone, p.on = h.ID, h.CFZone, h.SSL
		} else if certRoot(site, hosts, h.Host) == root && len(p.all) < maxNames {
			p.all = append(p.all, h.Host)
		}
	}
	return p
}

// wildcard are the names of the wildcard certificate: *.<domain> is good for
// one level only, so deeper subdomains are listed.
func (p *certPlan) wildcard() []string {
	names := []string{p.root, "*." + p.root}
	return append(names, uncovered(&ssl.Info{Hosts: names}, p.all)...)
}

// wanted are the names to show as missing when the certificate lacks them.
func (m *Manager) wanted(p certPlan) []string {
	if p.zone != "" && m.Store.Setting(SettingCFToken) != "" {
		return append(slices.Clone(p.all), "*."+p.root)
	}
	return p.all
}

// dnsToken is the Cloudflare token when it can prove a domain by DNS-01, the
// only way to a wildcard certificate ("" = it can't).
func (m *Manager) dnsToken(ctx context.Context, domain, zone string) string {
	tok := m.Store.Setting(SettingCFToken)
	if tok == "" || zone != "" {
		return tok
	}
	// The panel doesn't manage the domain's records, but its zone may be in
	// the same account.
	c, err := m.dns()
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, _, err := c.ZoneFor(ctx, domain); err != nil {
		return ""
	}
	return tok
}

// Issued tells how a certificate came out.
type Issued struct {
	Wildcard bool
	Skipped  []string // names left out: their DNS doesn't lead here
	Problem  error    // why it covers less than it should (nil = it doesn't)
}

// IssueSSL gets the certificate of a site's domain and its subdomains, then
// switches them to HTTPS.
func (m *Manager) IssueSSL(ctx context.Context, id int64) (Issued, error) {
	site, err := m.Store.Site(id)
	if err != nil {
		return Issued{}, err
	}
	return m.issueRoot(ctx, id, site.Domain, false, true)
}

// issueRoot gets the certificate of a domain: a wildcard one if its DNS can
// be written, else one with every name that leads here. activate turns on
// HTTPS for the domain itself too; without it, only when that is safe.
func (m *Manager) issueRoot(ctx context.Context, siteID int64, root string, renew, activate bool) (res Issued, err error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return res, err
	}
	hosts, err := m.Store.SiteHosts(siteID)
	if err != nil {
		return res, err
	}
	p := m.certPlan(site, hosts, root)
	file, _ := m.OLS.CertPaths(root)
	cur, _ := ssl.Read(file)
	poor := cur == nil || cur.Due(time.Now())

	tok := m.dnsToken(ctx, root, p.zone)
	if tok != "" {
		err = m.issue(ctx, p.wildcard(), ssl.Options{CloudflareToken: tok}, renew)
		if err == nil {
			res.Wildcard = true
		} else {
			err = fmt.Errorf("certificat wildcard: %w", err)
			res.Problem = err
		}
	}
	if !res.Wildcard {
		names, skipped, rerr := m.reachable(ctx, p.all)
		// A good certificate is not given up for a lesser one.
		if tok == "" || poor || !hasWildcard(cur, root) && len(uncovered(cur, names)) > 0 {
			if err = rerr; err == nil {
				res.Skipped = skipped
				err = m.issue(ctx, names, ssl.Options{}, renew)
			}
			base := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !slices.Contains(p.base, n) })
			if err != nil && rerr == nil && poor && len(base) < len(names) {
				// One bad subdomain must not leave the domain without HTTPS.
				res.Problem = errors.Join(res.Problem, err)
				err = m.issue(ctx, base, ssl.Options{}, renew)
			}
			if err != nil {
				err = errors.Join(res.Problem, err)
			}
		}
	}
	if err != nil {
		m.sslFailed(root, err)
		return Issued{}, err
	}
	if res.Problem != nil {
		m.sslFailed(root, res.Problem) // shown, and tried again later
	} else {
		m.setSSLState(root, SSLState{})
	}

	if p.hostID != 0 {
		_, err = m.Store.SiteHost(p.hostID)
	} else {
		_, err = m.Store.Site(siteID)
	}
	if err != nil {
		// Deleted meanwhile: leave nothing to renew.
		return Issued{}, errors.Join(err, m.forgetCerts(root))
	}
	if activate || p.on || m.pointsHere(ctx, root) {
		if p.zone != "" && p.cdn && !p.on {
			m.cdnHTTPS(ctx, p)
		}
		if p.hostID != 0 {
			err = m.Store.SetHostSSL(p.hostID, true)
		} else {
			err = m.Store.SetSiteSSL(siteID, true)
		}
		if err != nil {
			return res, err
		}
	}
	// Subdomains that had a certificate of their own use this one now.
	info, _ := ssl.Read(file)
	var old []string
	for _, h := range hosts {
		if h.SSL && h.Host != root && certRoot(site, hosts, h.Host) == root && len(uncovered(info, []string{h.Host})) == 0 {
			if err := m.Store.SetHostSSL(h.ID, false); err != nil {
				return res, err
			}
			old = append(old, h.Host)
		}
	}
	if err := m.Apply(); err != nil {
		return res, err
	}
	if err := m.SyncMailTLS(); err != nil {
		log.Printf("certificat e-mail: %v", err)
	}
	return res, m.forgetCerts(old...)
}

// IssueHostSSL gives one more domain or subdomain of a site HTTPS.
func (m *Manager) IssueHostSSL(ctx context.Context, siteID, hostID int64) (Issued, error) {
	return m.issueHost(ctx, siteID, hostID, false, true)
}

// issueHost puts a subdomain in its domain's certificate, or else gets it
// one of its own. Unless asked by a person, it respects the pause after a
// failure of the domain's certificate.
func (m *Manager) issueHost(ctx context.Context, siteID, hostID int64, renew, asked bool) (Issued, error) {
	site, hosts, h, err := m.host(siteID, hostID)
	if err != nil {
		return Issued{}, err
	}
	root := certRoot(site, hosts, h.Host)
	if root == h.Host {
		return m.issueRoot(ctx, siteID, root, renew, true)
	}
	p := m.certPlan(site, hosts, root)
	if m.canJoin(ctx, p, h.Host, asked) {
		res, err := m.issueRoot(ctx, siteID, root, renew, false)
		if m.SharedCert(h.Host) != "" {
			m.setSSLState(h.Host, SSLState{})
			return res, err
		}
		if err != nil {
			log.Printf("ssl %s: certificat separat, cel al domeniului %s nu merge: %v", h.Host, root, err)
		}
	}

	names := []string{h.Host}
	opt := ssl.Options{CloudflareToken: m.dnsToken(ctx, h.Host, h.CFZone)}
	if opt.CloudflareToken == "" {
		names, _, err = m.reachable(ctx, names)
	}
	if err == nil {
		err = m.issue(ctx, names, opt, renew)
		if err != nil && opt.CloudflareToken != "" {
			herr := m.issue(ctx, names, ssl.Options{}, renew)
			if err = errors.Join(err, herr); herr == nil {
				err = nil
			}
		}
	}
	if err != nil {
		m.sslFailed(h.Host, err)
		return Issued{}, err
	}
	m.setSSLState(h.Host, SSLState{})
	if _, err := m.Store.SiteHost(hostID); err != nil {
		return Issued{}, errors.Join(err, m.forgetCerts(h.Host)) // deleted meanwhile
	}
	if err := m.Store.SetHostSSL(hostID, true); err != nil {
		return Issued{}, err
	}
	return Issued{}, m.Apply()
}

// canJoin reports whether asking for the domain's certificate again may get
// one that covers the subdomain.
func (m *Manager) canJoin(ctx context.Context, p certPlan, host string, asked bool) bool {
	if !slices.Contains(p.all, host) {
		return false
	}
	m.stateMu.Lock()
	next := m.sslStates()[p.root].Next
	m.stateMu.Unlock()
	if !asked && time.Now().Before(next) {
		return false
	}
	if m.dnsToken(ctx, p.root, p.zone) != "" {
		return true
	}
	if !p.on && !m.pointsHere(ctx, p.root) {
		return false
	}
	names, _, err := m.reachable(ctx, p.all)
	return err == nil && slices.Contains(names, host)
}

func (m *Manager) certFile(domain string) string {
	cert, _ := m.OLS.CertPaths(domain)
	return cert
}

// forgetCerts deletes certificates and stops their renewals. Whoever used
// one of them goes back to what it has itself.
func (m *Manager) forgetCerts(domains ...string) error {
	if len(domains) == 0 {
		return nil
	}
	for _, d := range domains {
		_ = os.RemoveAll(filepath.Dir(m.certFile(d)))
		if m.SSL != nil {
			if err := m.SSL.Forget(d); err != nil {
				log.Printf("ssl %s: %v", d, err)
			}
		}
		m.setSSLState(d, SSLState{})
	}
	list, err := m.Store.Sites()
	if err != nil {
		return err
	}
	all, err := m.Store.AllSiteHosts()
	if err != nil {
		return err
	}
	var names []string
	for _, s := range list {
		names = append(names, s.Domain)
		for _, h := range all[s.ID] {
			names = append(names, h.Host)
		}
	}
	for _, d := range domains {
		if slices.ContainsFunc(names, func(n string) bool { return under(n, d) }) {
			return m.Apply()
		}
	}
	return nil
}

// Cert is one row of the certificate list.
type Cert struct {
	Name    string
	SiteID  int64     // 0 = the panel's
	HostID  int64     // another domain of that site
	On      bool      // HTTPS is on with this certificate
	Managed bool      // the panel writes the domain's DNS
	Info    *ssl.Info // nil = none
	Shared  string    // without one: the domain whose certificate is used
	Missing []string  // names the certificate doesn't cover
	State   SSLState
}

// Days left until the certificate expires.
func (c Cert) Days() int { return c.Info.Days(time.Now()) }

// Low: the renewals didn't work and the end is near.
func (c Cert) Low() bool { return c.Info != nil && c.Info.Due(time.Now()) }

func (m *Manager) cert(name string, id int64, names []string, st map[string]SSLState) Cert {
	c := Cert{Name: name, SiteID: id, State: st[name]}
	if info, err := ssl.Read(m.certFile(name)); err == nil {
		c.Info = info
		c.Missing = uncovered(info, names)
	} else if c.Shared = m.SharedCert(name); c.Shared != "" {
		info, _ := ssl.Read(m.certFile(c.Shared))
		c.Missing = uncovered(info, names)
	}
	return c
}

func (m *Manager) rootCert(site *store.Site, hosts []store.SiteHost, root string, st map[string]SSLState) Cert {
	p := m.certPlan(site, hosts, root)
	c := m.cert(root, site.ID, m.wanted(p), st)
	c.HostID, c.On = p.hostID, p.on
	c.Managed = p.zone != "" && m.Store.Setting(SettingCFToken) != ""
	return c
}

// SiteCert describes a site's certificate.
func (m *Manager) SiteCert(site *store.Site) Cert {
	hosts, _ := m.Store.SiteHosts(site.ID)
	return m.rootCert(site, hosts, site.Domain, m.sslStates())
}

func (m *Manager) panelNames() []string {
	names := []string{m.OLS.PanelHost}
	if m.OLS.WebmailOn() {
		names = append(names, ols.WebmailHost(m.OLS.PanelHost))
	}
	return names
}

// Certs lists the certificates of the panel and of every domain, and the
// subdomains that their domain's certificate doesn't cover.
func (m *Manager) Certs() []Cert {
	st := m.sslStates()
	var out []Cert
	for _, n := range m.panelNames() {
		c := m.cert(n, 0, nil, st)
		c.On = c.Info != nil
		out = append(out, c)
	}
	list, _ := m.Store.Sites()
	for i := range list {
		site := &list[i]
		hosts, _ := m.Store.SiteHosts(site.ID)
		out = append(out, m.rootCert(site, hosts, site.Domain, st))
		var subs []Cert
		for _, h := range hosts {
			if certRoot(site, hosts, h.Host) == h.Host {
				out = append(out, m.rootCert(site, hosts, h.Host, st))
			} else if m.SharedCert(h.Host) == "" {
				c := m.cert(h.Host, site.ID, []string{h.Host}, st)
				c.HostID, c.On = h.ID, h.SSL
				subs = append(subs, c)
			}
		}
		out = append(out, subs...) // after the domains that may cover them
	}
	return out
}

func (m *Manager) sslKicks() chan struct{} {
	m.kickNew.Do(func() { m.kicks = make(chan struct{}, 1) })
	return m.kicks
}

// sslSoon has the certificates checked now rather than within the hour,
// without waiting out an earlier failure of this one.
func (m *Manager) sslSoon(domain string) {
	m.stateMu.Lock()
	st := m.sslStates()
	if s, ok := st[domain]; ok {
		s.Next = time.Time{}
		st[domain] = s
		if err := m.saveSSLStates(st); err != nil {
			log.Printf("ssl: %v", err)
		}
	}
	m.stateMu.Unlock()
	select {
	case m.sslKicks() <- struct{}{}:
	default:
	}
}

// CheckSSL issues missing certificates (when automatic SSL is on), renews
// those acme.sh's cron job didn't, and extends a certificate when more of
// the domain's names lead here.
func (m *Manager) CheckSSL(ctx context.Context) {
	defer func() { // also what acme.sh renewed by itself
		if err := m.SyncMailTLS(); err != nil {
			log.Printf("certificat e-mail: %v", err)
		}
	}()
	m.ensureMailHosts(ctx) // before the certificates that need the name
	if err := m.ensureHostMail(ctx); err != nil {
		log.Printf("DNS e-mail %s: %v", m.MailHost, err)
	}
	for _, c := range m.Certs() {
		if ctx.Err() != nil {
			return
		}
		if time.Now().Before(c.State.Next) {
			continue
		}
		if c.HostID != 0 && c.Shared == "" && m.SharedCert(c.Name) != "" {
			continue // covered since the list was made
		}
		what := m.sslWork(ctx, &c)
		if what == "" {
			continue
		}
		var err error
		renew := what != "emis"
		if c.HostID != 0 {
			_, err = m.issueHost(ctx, c.SiteID, c.HostID, renew, false)
		} else if c.SiteID == 0 {
			err = m.issuePanelHost(ctx, c.Name, renew)
		} else {
			_, err = m.issueRoot(ctx, c.SiteID, c.Name, renew, true)
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			log.Printf("ssl %s: certificat %s", c.Name, what)
			m.Store.AddAudit("sistem", "", "certificat SSL "+what+": "+c.Name)
			continue
		}
		log.Printf("ssl %s: %v", c.Name, err)
		// Only an expiring certificate is urgent, and one failure may pass.
		// CertLoop tells again as the end comes closer.
		if c.Low() && c.State.Fails+1 == 3 && m.Notify != nil {
			m.Notify("⚠️ Certificatul SSL al "+c.Name+" nu se poate reînnoi",
				fmt.Sprintf("Expiră în %d zile (%s).\n%v", c.Days(), c.Info.NotAfter.Format("2006-01-02"), err))
		}
	}
}

// cdnHTTPS has Cloudflare talk HTTPS with this server. Without the permission
// for that, visitors still get no redirect loop: the web server doesn't
// redirect those who reached Cloudflare over HTTPS.
func (m *Manager) cdnHTTPS(ctx context.Context, p certPlan) {
	c, err := m.cfAPI()
	if err == nil {
		err = m.fixSSLMode(ctx, c, p.zone)
	}
	if err != nil {
		log.Printf("ssl %s: modul SSL din Cloudflare: %v", p.root, err)
	}
}

// sslWork decides what a certificate needs now ("" = nothing).
func (m *Manager) sslWork(ctx context.Context, c *Cert) string {
	if c.Low() {
		return "reînnoit"
	}
	if !m.SSLAuto() {
		return ""
	}
	// Behind an unknown proxy that talks plain HTTP to this server, the
	// redirect to HTTPS would loop, so only names that lead straight here,
	// or whose DNS is the panel's (see cdnHTTPS).
	here := c.Managed || m.pointsHere(ctx, c.Name)
	if here && !c.On && c.Shared == "" {
		return "emis"
	}
	for _, h := range c.Missing {
		if strings.HasPrefix(h, "*.") {
			if c.Info != nil {
				return "extins" // proven by DNS, wherever the name leads
			}
		} else if c.Managed || here && m.pointsHere(ctx, h) {
			if c.Info == nil {
				return "emis"
			}
			return "extins"
		}
	}
	return ""
}
