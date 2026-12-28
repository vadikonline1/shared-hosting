package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Settings of the certificates.
const (
	SettingSSLCA    = "ssl_ca"    // SSLOrders key; "" = the first
	SettingSSLEmail = "ssl_email" // contact at the authorities
	SettingSSLAuto  = "ssl_auto"  // "off" = only by button
	SettingSSLState = "ssl_state" // JSON: failures by certificate
)

// sslOrders are the authorities to try, in order, for each choice.
var sslOrders = map[string][]string{
	"letsencrypt+": {ssl.LetsEncrypt, ssl.ZeroSSL},
	"zerossl+":     {ssl.ZeroSSL, ssl.LetsEncrypt},
	"letsencrypt":  {ssl.LetsEncrypt},
	"zerossl":      {ssl.ZeroSSL},
}

// SSLOrder is the saved choice of authorities (a sslOrders key).
func (m *Manager) SSLOrder() string {
	if v := m.Store.Setting(SettingSSLCA); sslOrders[v] != nil {
		return v
	}
	return "letsencrypt+"
}

// SSLEmail is the contact given to the authorities.
func (m *Manager) SSLEmail() string {
	if v := m.Store.Setting(SettingSSLEmail); v != "" {
		return v
	}
	return m.ACMEEmail
}

// SSLAuto reports whether sites get a certificate without being asked.
func (m *Manager) SSLAuto() bool { return m.Store.Setting(SettingSSLAuto) != "off" }

// SaveSSLSettings stores the choices from Settings → SSL.
func (m *Manager) SaveSSLSettings(order, email string, auto bool) error {
	if sslOrders[order] == nil {
		return errors.New("autoritate de certificare necunoscută")
	}
	email = strings.TrimSpace(email)
	if email != "" {
		a, err := mail.ParseAddress(email)
		if err != nil || a.Address != email || strings.HasPrefix(email, "-") {
			return errors.New("adresă de e-mail invalidă")
		}
	} else if order == "zerossl" && m.ACMEEmail == "" {
		return errors.New("ZeroSSL cere o adresă de e-mail")
	}
	v := "on"
	if !auto {
		v = "off"
	}
	for _, kv := range [][2]string{{SettingSSLCA, order}, {SettingSSLEmail, email}, {SettingSSLAuto, v}} {
		if err := m.Store.SetSetting(kv[0], kv[1]); err != nil {
			return err
		}
	}
	// Whatever was failing may work with the new choices: try again soon.
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	st := m.sslStates()
	for k, s := range st {
		s.Next = time.Time{}
		st[k] = s
	}
	return m.saveSSLStates(st)
}

// SSLState is what went wrong with a certificate; the zero value = nothing.
type SSLState struct {
	Error string    `json:"error,omitempty"`
	Fails int       `json:"fails,omitempty"`
	Next  time.Time `json:"next,omitzero"` // no automatic try before
}

func (m *Manager) sslStates() map[string]SSLState {
	st := map[string]SSLState{}
	_ = json.Unmarshal([]byte(m.Store.Setting(SettingSSLState)), &st)
	return st
}

func (m *Manager) saveSSLStates(st map[string]SSLState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(SettingSSLState, string(b))
}

func (m *Manager) setSSLState(name string, s SSLState) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	st := m.sslStates()
	if _, ok := st[name]; !ok && s == (SSLState{}) {
		return
	}
	if s == (SSLState{}) {
		delete(st, name)
	} else {
		st[name] = s
	}
	if err := m.saveSSLStates(st); err != nil {
		log.Printf("ssl: %v", err)
	}
}

// sslFailed records a failure and puts the next automatic try 1, 2, 4… up
// to 24 hours away: authorities limit failed validations per host.
func (m *Manager) sslFailed(name string, err error) SSLState {
	m.stateMu.Lock()
	s := m.sslStates()[name]
	m.stateMu.Unlock()
	s.Fails++
	s.Error = err.Error()
	// A little less than the full hours, so the hourly round isn't missed.
	s.Next = time.Now().Add(min(24*time.Hour, time.Hour<<min(s.Fails-1, 5)) - 5*time.Minute)
	m.setSSLState(name, s)
	return s
}

// issue gets one certificate, from the next authority when one refuses.
func (m *Manager) issue(ctx context.Context, hosts []string, opt ssl.Options, renew bool) error {
	m.sslMu.Lock()
	defer m.sslMu.Unlock()
	name := hosts[0]
	cert, key := m.OLS.CertPaths(name)
	cur, _ := ssl.Read(cert)
	opt.Email = m.SSLEmail()
	var errs []error
	for _, ca := range sslOrders[m.SSLOrder()] {
		if ca == ssl.ZeroSSL && opt.Email == "" {
			errs = append(errs, errors.New("ZeroSSL: lipsește adresa de e-mail (Setări → SSL)"))
			continue
		}
		opt.CA = ca
		// Otherwise acme.sh would keep a certificate it considers good.
		opt.Force = renew || cur != nil && (cur.CA != ca || cur.Due(time.Now()))
		err := m.SSL.Issue(ctx, hosts, cert, key, opt)
		if err == nil {
			m.setSSLState(name, SSLState{})
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *Manager) lookup(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if m.Resolve != nil {
		return m.Resolve(ctx, host)
	}
	return net.DefaultResolver.LookupHost(ctx, host)
}

// isMe reports whether one of the addresses is this server's public one.
func (m *Manager) isMe(addrs []string) bool {
	me := net.ParseIP(m.PublicIP())
	if me == nil || me.IsPrivate() || me.IsLoopback() {
		return false // no authority can reach it
	}
	return slices.ContainsFunc(addrs, func(a string) bool { return me.Equal(net.ParseIP(a)) })
}

// pointsHere reports whether DNS sends a host straight to this server.
func (m *Manager) pointsHere(ctx context.Context, host string) bool {
	addrs, err := m.lookup(ctx, host)
	return err == nil && m.isMe(addrs)
}

// reachable splits a site's names for HTTP validation: one name without DNS
// would make the authority refuse the whole certificate. When the domain
// itself points here, the other names must too; when it doesn't (a CDN or
// NAT in front), only names without any DNS record are left out. A lookup
// that merely failed leaves nothing out, or a renewal could lose names.
func (m *Manager) reachable(ctx context.Context, hosts []string) (ok, skipped []string, err error) {
	direct := m.pointsHere(ctx, hosts[0])
	for i, h := range hosts {
		addrs, lerr := m.lookup(ctx, h)
		var de *net.DNSError
		good := !(errors.As(lerr, &de) && de.IsNotFound)
		if direct && lerr == nil {
			good = m.isMe(addrs)
		}
		switch {
		case good:
			ok = append(ok, h)
		case i == 0:
			return nil, nil, fmt.Errorf("%s nu are înregistrare DNS: adaugă un A spre %s, apoi încearcă din nou", h, m.PublicIP())
		default:
			skipped = append(skipped, h)
		}
	}
	return ok, skipped, nil
}

// sslPlan is what a site's certificate should cover, and how to prove it.
func (m *Manager) sslPlan(site *store.Site) ([]string, ssl.Options, error) {
	var opt ssl.Options
	if site.CFZone != "" {
		opt.CloudflareToken = m.Store.Setting(SettingCFToken)
	}
	if site.Wildcard {
		// *.<domain> covers www, panel. and admin.; only DNS-01 can prove it.
		if opt.CloudflareToken == "" {
			return nil, opt, errors.New("certificatul wildcard cere DNS-ul site-ului în Cloudflare (Sincronizează DNS)")
		}
		return []string{site.Domain, "*." + site.Domain}, opt, nil
	}
	o := m.toOLS(*site)
	hosts := ols.Hosts(o)
	if site.PanelAlias {
		hosts = append(hosts, m.aliasHosts(o)...)
	}
	return hosts, opt, nil
}

// IssueSSL gets a certificate covering the site's hostnames (and the panel
// aliases when enabled), then switches the site to HTTPS. It returns the
// hostnames left out because their DNS doesn't lead here.
func (m *Manager) IssueSSL(ctx context.Context, id int64) ([]string, error) {
	return m.issueSite(ctx, id, false)
}

func (m *Manager) issueSite(ctx context.Context, id int64, renew bool) (skipped []string, err error) {
	site, err := m.Store.Site(id)
	if err != nil {
		return nil, err
	}
	hosts, opt, err := m.sslPlan(site)
	if err == nil && opt.CloudflareToken == "" {
		hosts, skipped, err = m.reachable(ctx, hosts)
	}
	if err == nil {
		err = m.issue(ctx, hosts, opt, renew)
	}
	if err != nil {
		m.sslFailed(site.Domain, err)
		return nil, err
	}
	if _, err := m.Store.Site(id); err != nil {
		// Deleted meanwhile: leave nothing to renew.
		cert, _ := m.OLS.CertPaths(site.Domain)
		_ = os.RemoveAll(filepath.Dir(cert))
		_ = m.SSL.Forget(site.Domain)
		return nil, err
	}
	if err := m.Store.SetSiteSSL(id, true); err != nil {
		return nil, err
	}
	return skipped, m.Apply()
}

// IssuePanelSSL gets a certificate for the main panel hostname.
func (m *Manager) IssuePanelSSL(ctx context.Context) error {
	if err := m.issuePanelHost(ctx, m.OLS.PanelHost, false); err != nil {
		return err
	}
	if m.OLS.WebmailOn() {
		// Separate certificate: webmail.<panel host> may have no DNS record
		// yet, and that must not block the panel's own certificate.
		wh := ols.WebmailHost(m.OLS.PanelHost)
		if err := m.issuePanelHost(ctx, wh, false); err != nil {
			log.Printf("certificat webmail %s: %v", wh, err)
		}
	}
	return nil
}

func (m *Manager) issuePanelHost(ctx context.Context, host string, renew bool) error {
	hosts, _, err := m.reachable(ctx, []string{host})
	if err == nil {
		err = m.issue(ctx, hosts, ssl.Options{}, renew)
	}
	if err != nil {
		m.sslFailed(host, err)
		return err
	}
	if host == m.OLS.PanelHost {
		if err := m.SyncMailTLS(); err != nil {
			log.Printf("certificat e-mail: %v", err)
		}
	}
	return m.Apply()
}

// Cert is one row of the certificate list.
type Cert struct {
	Name    string
	SiteID  int64     // 0 = the panel's
	HostID  int64     // another domain of that site
	Info    *ssl.Info // nil = none
	Missing []string  // names of the site the certificate doesn't cover
	State   SSLState
}

// Days left until the certificate expires.
func (c Cert) Days() int { return c.Info.Days(time.Now()) }

// Low: the renewals didn't work and the end is near.
func (c Cert) Low() bool { return c.Info != nil && c.Info.Due(time.Now()) }

func (m *Manager) cert(name string, id int64, hosts []string, st map[string]SSLState) Cert {
	c := Cert{Name: name, SiteID: id, State: st[name]}
	file, _ := m.OLS.CertPaths(name)
	if info, err := ssl.Read(file); err == nil {
		c.Info = info
		for _, h := range hosts {
			if !info.Covers(h) && !slices.Contains(info.Hosts, h) {
				c.Missing = append(c.Missing, h)
			}
		}
	}
	return c
}

// SiteCert describes a site's certificate.
func (m *Manager) SiteCert(site *store.Site) Cert {
	hosts, _, _ := m.sslPlan(site)
	return m.cert(site.Domain, site.ID, hosts, m.sslStates())
}

func (m *Manager) panelNames() []string {
	names := []string{m.OLS.PanelHost}
	if m.OLS.WebmailOn() {
		names = append(names, ols.WebmailHost(m.OLS.PanelHost))
	}
	return names
}

// Certs lists the certificates of the panel and of every site.
func (m *Manager) Certs() []Cert {
	st := m.sslStates()
	var out []Cert
	for _, n := range m.panelNames() {
		out = append(out, m.cert(n, 0, nil, st))
	}
	list, _ := m.Store.Sites()
	for i := range list {
		hosts, _, _ := m.sslPlan(&list[i])
		out = append(out, m.cert(list[i].Domain, list[i].ID, hosts, st))
		more, _ := m.Store.SiteHosts(list[i].ID)
		for _, h := range more {
			if !h.SSL && m.siteCertCovers(&list[i], h.Host) {
				continue
			}
			c := m.cert(h.Host, list[i].ID, hostNames(&list[i], more, h.Host), st)
			c.HostID = h.ID
			out = append(out, c)
		}
	}
	return out
}

// SSLLoop looks after the certificates until ctx ends.
func (m *Manager) SSLLoop(ctx context.Context, every time.Duration) {
	// After a boot or an update, OLS needs a moment to answer the challenge.
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.CheckSSL(ctx)
		t.Reset(every)
	}
}

// CheckSSL issues missing certificates (when automatic SSL is on), renews
// those acme.sh's cron job didn't, and extends a certificate when more of
// the site's names lead here.
func (m *Manager) CheckSSL(ctx context.Context) {
	for _, c := range m.Certs() {
		if ctx.Err() != nil {
			return
		}
		if time.Now().Before(c.State.Next) {
			continue
		}
		what := m.sslWork(ctx, &c)
		if what == "" {
			continue
		}
		var err error
		if c.HostID != 0 {
			_, err = m.issueHost(ctx, c.SiteID, c.HostID, c.Info != nil)
		} else if c.SiteID == 0 {
			err = m.issuePanelHost(ctx, c.Name, c.Info != nil)
		} else {
			_, err = m.issueSite(ctx, c.SiteID, c.Info != nil)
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
		if fails := c.State.Fails + 1; c.Low() && (fails == 3 || fails > 3 && c.Days() < 7) && m.Notify != nil {
			m.Notify("⚠️ Certificatul SSL al "+c.Name+" nu se poate reînnoi",
				fmt.Sprintf("Expiră în %d zile (%s).\n%v", c.Days(), c.Info.NotAfter.Format("2006-01-02"), err))
		}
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
	if c.Info == nil {
		// Behind a proxy that talks plain HTTP to this server, the redirect
		// to HTTPS would loop, so only names that lead straight here.
		if m.pointsHere(ctx, c.Name) {
			return "emis"
		}
		return ""
	}
	for _, h := range c.Missing {
		if m.pointsHere(ctx, c.Name) && m.pointsHere(ctx, h) {
			return "extins"
		}
	}
	return ""
}
