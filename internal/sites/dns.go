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
	ListRecords(ctx context.Context, zone string) ([]cloudflare.Record, error)
	GetRecord(ctx context.Context, zone, id string) (cloudflare.Record, error)
	CreateRecord(ctx context.Context, zone string, r cloudflare.Record) (cloudflare.Record, error)
	PatchRecord(ctx context.Context, zone, id string, r cloudflare.Record) (cloudflare.Record, error)
	DeleteRecord(ctx context.Context, zone, id string) error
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
		names = append(names, ols.PanelHosts(o)...)
	}
	if m.ownWebmail(site) {
		names = append(names, ols.WebmailHost(site.Domain))
	}
	return names
}

// SyncDNS connects a site to Cloudflare: its host names are pointed at this
// server there, then the other records are synced both ways. For a site
// already connected it only syncs, and applies a changed proxy choice.
//
// A domain connected for the first time also answers on any subdomain, and
// its wildcard certificate is asked for.
func (m *Manager) SyncDNS(ctx context.Context, id int64, proxied bool) error {
	before, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	err = m.syncDNS(ctx, id, proxied)
	if site, serr := m.Store.Site(id); serr == nil && before.CFZone == "" && site.CFZone != "" {
		if site.Wildcard != before.Wildcard {
			err = errors.Join(err, m.Apply())
		}
		m.sslSoon(site.Domain)
	}
	return err
}

func (m *Manager) syncDNS(ctx context.Context, id int64, proxied bool) error {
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
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	if site.CFZone == "" {
		zone, zoneName, err := c.ZoneFor(ctx, site.Domain)
		if err != nil {
			return err
		}
		if err := m.upsertNames(ctx, c, site.ID, zone, m.dnsNames(site), ip, proxied); err != nil {
			return err
		}
		if err := m.Store.SetSiteZone(id, zone, proxied); err != nil {
			return err
		}
		hosts, err := m.Store.SiteHosts(id)
		if err != nil {
			return err
		}
		site.CFZone, site.CFProxied = zone, proxied
		if zoneName == site.Domain && !site.Wildcard {
			// The sync below makes the * record, unless there is one already:
			// that one stays as it is.
			if err := m.Store.SetSiteWildcard(id, true); err != nil {
				return err
			}
			site.Wildcard = true
		}
		for i := range hosts {
			// Other domains only when their DNS is managed here already.
			if h := &hosts[i]; h.CFZone != "" || under(h.Host, site.Domain) {
				if err := m.syncHostDNS(ctx, site, hosts, h, proxied); err != nil {
					return fmt.Errorf("%s: %w", h.Host, err)
				}
			}
		}
	}
	res, err := m.syncSiteLocked(ctx, id)
	if err = errors.Join(err, res.err()); err != nil {
		return err
	}
	if proxied == site.CFProxied {
		return nil
	}
	if err := m.Store.SetSiteZone(id, site.CFZone, proxied); err != nil {
		return err
	}
	return m.setProxied(ctx, c, site, proxied)
}

// upsertNames points names at this server, except those left to Cloudflare.
func (m *Manager) upsertNames(ctx context.Context, c DNSProvider, siteID int64, zone string, names []string, ip net.IP, proxied bool) error {
	released, err := m.Store.ReleasedDNS(siteID)
	if err != nil {
		return err
	}
	for _, n := range names {
		if released["auto:addr "+n] {
			continue
		}
		if err := c.Upsert(ctx, zone, addrType(ip), n, ip.String(), proxied); err != nil {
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
	if err := m.Store.SetSetting(SettingCFToken, token); err != nil {
		return err
	}
	m.KickCF()
	return nil
}
