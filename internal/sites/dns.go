package sites

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// DNSProvider is the part of the Cloudflare client the manager uses.
type DNSProvider interface {
	Verify(ctx context.Context) error
	ZoneFor(ctx context.Context, domain string) (id, name string, err error)
	Upsert(ctx context.Context, zone, typ, name, content string, proxied bool) error
	DeleteOwned(ctx context.Context, zone, name string) error
	Ensure(ctx context.Context, zone string, r cloudflare.Record, sameKind func(cloudflare.Record) bool) error
	DeleteOwnedTypes(ctx context.Context, zone, name string, types ...string) error
}

var ErrNoCFToken = errors.New("configurează mai întâi tokenul Cloudflare în Setări")

func (m *Manager) dns() (DNSProvider, error) {
	tok := m.Store.Setting(SettingCFToken)
	if tok == "" {
		return nil, ErrNoCFToken
	}
	if m.DNS != nil {
		return m.DNS(tok), nil
	}
	return cloudflare.New(tok), nil
}

// PublicIP is where DNS records point.
func (m *Manager) PublicIP() string {
	if ip := m.Store.Setting(SettingPublicIP); ip != "" {
		return ip
	}
	return m.DefaultIP
}

func (m *Manager) dnsNames(site *store.Site) []string {
	o := ols.Site{Domain: site.Domain, Wildcard: site.Wildcard}
	names := ols.Hosts(o)
	if site.PanelAlias {
		names = append(names, m.aliasHosts(o)...)
	}
	return names
}

// aliasHosts are the service hostnames of a site with panel aliases on:
// panel., admin. and, with webmail installed, webmail.
func (m *Manager) aliasHosts(o ols.Site) []string {
	h := ols.PanelHosts(o)
	if m.OLS != nil && m.OLS.WebmailOn() {
		h = append(h, ols.WebmailHost(o.Domain))
	}
	return h
}

// SyncDNS points the site's hostnames at this server in Cloudflare.
func (m *Manager) SyncDNS(ctx context.Context, id int64, proxied bool) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	c, err := m.dns()
	if err != nil {
		return err
	}
	ip := net.ParseIP(m.PublicIP())
	if ip == nil {
		return errors.New("IP-ul public al serverului nu e setat (Setări)")
	}
	typ := "A"
	if ip.To4() == nil {
		typ = "AAAA"
	}
	zone, _, err := c.ZoneFor(ctx, site.Domain)
	if err != nil {
		return err
	}
	for _, n := range m.dnsNames(site) {
		if err := c.Upsert(ctx, zone, typ, n, ip.String(), proxied); err != nil {
			return err
		}
	}
	site.CFZone, site.CFProxied = zone, proxied
	if err := m.Store.UpdateApp(site); err != nil {
		return err
	}
	hosts, err := m.Store.SiteHosts(id)
	if err != nil {
		return err
	}
	for i := range hosts {
		// Other domains only when their DNS is managed here already.
		if h := &hosts[i]; h.CFZone != "" || under(h.Host, site.Domain) {
			if err := m.syncHostDNS(ctx, site, hosts, h, proxied); err != nil {
				return fmt.Errorf("%s: %w", h.Host, err)
			}
		}
	}
	return nil
}

func (m *Manager) removeDNS(ctx context.Context, site *store.Site) error {
	c, err := m.dns()
	if err != nil {
		return err
	}
	for _, n := range m.dnsNames(site) {
		if err := c.DeleteOwned(ctx, site.CFZone, n); err != nil {
			return err
		}
	}
	return nil
}

// SaveCloudflareToken verifies a token before storing it.
func (m *Manager) SaveCloudflareToken(ctx context.Context, token string) error {
	if token == "" {
		return m.Store.SetSetting(SettingCFToken, "")
	}
	var c DNSProvider = cloudflare.New(token)
	if m.DNS != nil {
		c = m.DNS(token)
	}
	if err := c.Verify(ctx); err != nil {
		return err
	}
	return m.Store.SetSetting(SettingCFToken, token)
}
