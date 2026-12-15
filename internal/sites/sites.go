// Package sites ties together the store, the OLS renderer, MariaDB and SSL
// for the life cycle of one hosted site.
package sites

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/dbm"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/validate"
)

type Manager struct {
	Store      *store.Store
	OLS        *ols.Renderer
	DB         dbm.Admin
	SSL        ssl.Issuer
	PHPVersion string

	mu sync.Mutex // serialises config rendering
}

func toOLS(s store.Site) ols.Site {
	return ols.Site{Domain: s.Domain, Slug: s.Slug, Kind: s.Kind, PanelAlias: s.PanelAlias, SSL: s.SSL}
}

// Apply re-renders the OLS config from the store and requests a reload.
func (m *Manager) Apply() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.Store.Sites()
	if err != nil {
		return err
	}
	var os_ []ols.Site
	for _, s := range all {
		os_ = append(os_, toOLS(s))
	}
	if err := m.OLS.RenderAll(os_); err != nil {
		return err
	}
	return m.OLS.Reload()
}

const welcome = `<!doctype html>
<html lang="ro"><meta charset="utf-8"><title>%s</title>
<body style="font-family:system-ui;max-width:40rem;margin:4rem auto">
<h1>%s</h1><p>Site-ul a fost creat. Încarcă fișierele în <code>public_html</code>.</p></body></html>
`

func (m *Manager) Create(domain, kind string, panelAlias bool) (*store.Site, error) {
	d, err := validate.Domain(domain)
	if err != nil {
		return nil, err
	}
	if d == m.OLS.PanelHost {
		return nil, errors.New("acest domeniu este folosit de panel")
	}
	if kind != "php" && kind != "static" {
		return nil, errors.New("tip de site necunoscut")
	}
	slug, err := m.uniqueSlug(validate.SiteSlug(d))
	if err != nil {
		return nil, err
	}

	root := m.OLS.SiteRoot(d)
	if _, err := os.Lstat(root); err == nil {
		return nil, fmt.Errorf("directorul %s există deja", root)
	}
	// SitesRoot is setgid to the sites group (installer), so new dirs get
	// that group; set the bit again so it propagates further down.
	for _, dir := range []string{root, filepath.Join(root, "public_html"), filepath.Join(root, "logs"), filepath.Join(root, "tmp")} {
		if err := os.MkdirAll(dir, 0o775); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0o775|os.ModeSetgid); err != nil {
			return nil, err
		}
	}
	idx := "index.html"
	if err := os.WriteFile(filepath.Join(root, "public_html", idx), []byte(fmt.Sprintf(welcome, d, d)), 0o664); err != nil {
		return nil, err
	}

	site := &store.Site{Domain: d, Slug: slug, Kind: kind, PHPVersion: m.PHPVersion, PanelAlias: panelAlias}
	if kind == "static" {
		site.PHPVersion = ""
	}
	if err := m.Store.CreateSite(site); err != nil {
		_ = os.RemoveAll(root)
		return nil, err
	}
	if err := m.Apply(); err != nil {
		return site, fmt.Errorf("site salvat, dar configurarea OLS a eșuat: %w", err)
	}
	return site, nil
}

func (m *Manager) uniqueSlug(base string) (string, error) {
	slug := base
	for i := 2; i < 100; i++ {
		taken, err := m.Store.SlugTaken(slug)
		if err != nil {
			return "", err
		}
		if !taken {
			return slug, nil
		}
		suffix := strconv.Itoa(i)
		b := base
		if len(b)+len(suffix) > 12 {
			b = b[:12-len(suffix)]
		}
		slug = b + suffix
	}
	return "", errors.New("nu s-a putut genera un identificator unic")
}

// Delete removes the site's databases, config, certificate and files.
func (m *Manager) Delete(ctx context.Context, id int64) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	dbs, err := m.Store.Databases(id)
	if err != nil {
		return err
	}
	for _, d := range dbs {
		if err := m.DB.Drop(ctx, d.Name, d.User); err != nil {
			return fmt.Errorf("ștergere bază %s: %w", d.Name, err)
		}
	}
	if err := m.Store.DeleteSite(id); err != nil {
		return err
	}
	if err := m.Apply(); err != nil {
		return err
	}
	// The domain passed validation when it was stored, so root is a direct
	// child of SitesRoot; check again before removing anything.
	root := m.OLS.SiteRoot(site.Domain)
	if filepath.Dir(root) != filepath.Clean(m.OLS.SitesRoot) || strings.Contains(site.Domain, "/") {
		return errors.New("cale de site neașteptată, nu șterg fișierele")
	}
	cert, _ := m.OLS.CertPaths(site.Domain)
	_ = os.RemoveAll(filepath.Dir(cert))
	return os.RemoveAll(root)
}

// IssueSSL gets a certificate covering the site's hostnames (and the panel
// aliases when enabled), then switches the site to HTTPS.
func (m *Manager) IssueSSL(ctx context.Context, id int64) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	domains := ols.Hosts(toOLS(*site))
	if site.PanelAlias {
		domains = append(domains, ols.PanelHosts(toOLS(*site))...)
	}
	cert, key := m.OLS.CertPaths(site.Domain)
	if err := m.SSL.Issue(ctx, domains, cert, key); err != nil {
		return err
	}
	if err := m.Store.SetSiteSSL(id, true); err != nil {
		return err
	}
	return m.Apply()
}

// IssuePanelSSL gets a certificate for the main panel hostname.
func (m *Manager) IssuePanelSSL(ctx context.Context) error {
	cert, key := m.OLS.CertPaths(m.OLS.PanelHost)
	if err := m.SSL.Issue(ctx, []string{m.OLS.PanelHost}, cert, key); err != nil {
		return err
	}
	return m.Apply()
}

// CreateDatabase makes <slug>_<suffix> with a user of the same name and a
// generated password, which is returned once and never stored.
func (m *Manager) CreateDatabase(ctx context.Context, siteID int64, suffix string) (*store.Database, string, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, "", err
	}
	name, err := dbm.Names(site.Slug, suffix)
	if err != nil {
		return nil, "", err
	}
	pass := auth.RandomToken(18)
	if err := m.DB.Create(ctx, name, name, pass); err != nil {
		return nil, "", err
	}
	d := &store.Database{SiteID: siteID, Name: name, User: name}
	if err := m.Store.CreateDatabase(d); err != nil {
		_ = m.DB.Drop(ctx, name, name)
		return nil, "", err
	}
	return d, pass, nil
}

func (m *Manager) DeleteDatabase(ctx context.Context, siteID, dbID int64) error {
	d, err := m.Store.Database(dbID)
	if err != nil {
		return err
	}
	if d.SiteID != siteID {
		return store.ErrNotFound
	}
	if err := m.DB.Drop(ctx, d.Name, d.User); err != nil {
		return err
	}
	return m.Store.DeleteDatabase(dbID)
}
