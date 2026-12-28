package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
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
		opt.Force = renew || cur != nil && (cur.CA != ca || cur.Due(time.Now()) || len(uncovered(cur, hosts)) > 0)
		err := m.SSL.Issue(ctx, hosts, cert, key, opt)
		if err == nil {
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
	m.setSSLState(host, SSLState{})
	if host == m.OLS.PanelHost {
		if err := m.SyncMailTLS(); err != nil {
			log.Printf("certificat e-mail: %v", err)
		}
	}
	return m.Apply()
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
		case <-m.sslKicks():
			// A moment for the new DNS records, and for more new hosts.
			t.Reset(20 * time.Second)
			continue
		case <-t.C:
		}
		m.CheckSSL(ctx)
		t.Reset(every)
	}
}
