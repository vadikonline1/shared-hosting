package sites

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// PrivateMount is where an app container finds the site's private_html.
const PrivateMount = "/private_html"

var sweepLocks sync.Map // site id -> *sync.Mutex

// ServesPublic reports whether the web server serves something from the
// site's public_html: its own domain (the other kinds are answered by their
// application) or another host.
func (m *Manager) ServesPublic(site *store.Site) bool {
	if site.Kind == "php" || site.Kind == "static" {
		return true
	}
	hosts, _ := m.Store.SiteHosts(site.ID)
	return len(hosts) > 0
}

// preparePrivate creates the site's private_html, or closes it again.
func (m *Manager) preparePrivate(site *store.Site) error {
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	var readers []string
	if (site.IsApp() || m.usesDocker(site.ID)) && m.AppsUser != "" {
		if _, err := user.Lookup(m.AppsUser); err == nil {
			readers = append(readers, m.AppsUser)
		}
	}
	return fm.PreparePrivate(m.siteUser(site), readers...)
}

// privateBind mounts private_html, read-only, in the site's container. root
// is the site's directory as the Docker daemon sees it.
func (m *Manager) privateBind(site *store.Site, root string) []string {
	if err := m.preparePrivate(site); err != nil {
		log.Printf("%s: private_html: %v", site.Domain, err)
		if _, err := os.Stat(filepath.Join(m.OLS.SiteRoot(site.Domain), files.PrivateDir)); err != nil {
			return nil
		}
	}
	return []string{filepath.Join(root, files.PrivateDir) + ":" + PrivateMount + ":ro"}
}

// SweepSecrets moves the secrets found in a site's public_html to
// private_html, records them and tells the administrators.
func (m *Manager) SweepSecrets(siteID int64) ([]files.Moved, error) {
	mu, _ := sweepLocks.LoadOrStore(siteID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, err
	}
	if err := m.preparePrivate(site); err != nil {
		return nil, fmt.Errorf("private_html: %w", err)
	}
	if site.SecretsManual || !m.ServesPublic(site) {
		return nil, nil
	}
	known, err := m.Store.SiteSecrets(siteID)
	if err != nil {
		return nil, err
	}
	public := map[string]bool{}
	for _, k := range known {
		public[k.Path] = k.Public
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil, err
	}
	defer fm.Close()
	now := time.Now()
	closed := m.notServed(site)
	moved, err := fm.Sweep(func(rel string) bool {
		return public[rel] || slices.ContainsFunc(closed, func(dir string) bool { return strings.HasPrefix(rel, dir) })
	}, now)
	if len(moved) == 0 {
		return nil, err
	}
	var b strings.Builder
	for _, x := range moved {
		if serr := m.Store.SaveSiteSecret(store.SiteSecret{SiteID: siteID, Path: x.Path, Reason: x.Reason, At: now}); serr != nil {
			err = errors.Join(err, serr)
		}
		fmt.Fprintf(&b, "  %s/%s (%s)\n", files.PublicDir, x.Path, x.Reason)
		if x.Replaced != "" {
			fmt.Fprintf(&b, "    copia privată de dinainte: %s\n", x.Replaced)
		}
	}
	if m.SiteUsers == nil {
		err = errors.Join(err, m.Apply()) // refuse the new links by path
	}
	m.Store.AddAudit("sistem", "", fmt.Sprintf("%s: %d fișiere secrete mutate din public_html în private_html", site.Domain, len(moved)))
	if m.Notify != nil {
		go m.Notify("🔒 Fișiere secrete mutate: "+site.Domain,
			"Aceste fișiere erau în directorul public al site-ului și au fost mutate în "+files.MovedDir+"/:\n"+b.String()+
				"\nSite-ul le citește în continuare pe calea veche. Dacă au putut fi descărcate înainte, schimbă parolele și cheile din ele.\nDetalii și mutarea înapoi: panel → site → Secrete.")
	}
	return moved, err
}

// SweepSecretsLogged is SweepSecrets after another operation, whose result
// must not depend on it.
func (m *Manager) SweepSecretsLogged(siteID int64) []files.Moved {
	moved, err := m.SweepSecrets(siteID)
	if err != nil {
		log.Printf("site %d: fișiere secrete: %v", siteID, err)
	}
	return moved
}

// SweepDomain is SweepSecretsLogged by domain (SFTP knows only that).
func (m *Manager) SweepDomain(domain string) {
	list, _ := m.Store.Sites()
	for _, s := range list {
		if s.Domain == domain {
			m.SweepSecretsLogged(s.ID)
			return
		}
	}
}

// SecretsLoop looks for secrets in every site, for files that did not come
// through the panel (PHP, terminal, cron).
func (m *Manager) SecretsLoop(ctx context.Context, every time.Duration) {
	for {
		list, _ := m.Store.Sites()
		for _, s := range list {
			if ctx.Err() != nil {
				return
			}
			m.SweepSecretsLogged(s.ID)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// SecretInfo is a recorded secret and whether its files are where they
// should be.
type SecretInfo struct {
	store.SiteSecret
	Private string // where it is now, relative to the site
	Gone    bool   // no longer in private_html
	NoLink  bool   // nothing in public_html leads to it
}

// Secrets lists what was moved out of a site's public_html.
func (m *Manager) Secrets(site *store.Site) []SecretInfo {
	list, err := m.Store.SiteSecrets(site.ID)
	if err != nil || len(list) == 0 {
		return nil
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil
	}
	defer fm.Close()
	var out []SecretInfo
	for _, x := range list {
		i := SecretInfo{SiteSecret: x, Private: files.MovedDir + "/" + x.Path}
		if !x.Public {
			_, err := fm.Stat(i.Private)
			i.Gone, i.NoLink = err != nil, !fm.MovedLink(x.Path)
		}
		out = append(out, i)
	}
	return out
}

func (m *Manager) secret(siteID int64, path string) (*store.Site, *store.SiteSecret, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, nil, err
	}
	list, err := m.Store.SiteSecrets(siteID)
	if err != nil {
		return nil, nil, err
	}
	for i := range list {
		if list[i].Path == path {
			return site, &list[i], nil
		}
	}
	return nil, nil, store.ErrNotFound
}

// SecretAction changes one recorded secret: "unmove" puts the file back in
// public_html for good, "protect" lets it be moved again, "relink" restores
// the missing link, "forget" drops a record whose file is gone.
func (m *Manager) SecretAction(siteID int64, path, action string) error {
	site, x, err := m.secret(siteID, path)
	if err != nil {
		return err
	}
	if action == "forget" || action == "protect" && x.Public {
		if err := m.Store.DeleteSiteSecret(siteID, path); err != nil || action == "forget" {
			return err
		}
		_, err := m.SweepSecrets(siteID)
		return err
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	switch {
	case action == "unmove" && !x.Public:
		// Recorded first: a round in between must not move it again.
		x.Public = true
		if err := m.Store.SaveSiteSecret(*x); err != nil {
			return err
		}
		if err := fm.Unmove(path); err != nil {
			x.Public = false
			return errors.Join(err, m.Store.SaveSiteSecret(*x))
		}
		return nil
	case action == "relink" && !x.Public:
		return fm.Relink(path)
	}
	return errors.New("acțiune necunoscută")
}

// SetSecretsAuto turns the automatic moving on or off for a site.
func (m *Manager) SetSecretsAuto(siteID int64, on bool) error {
	if err := m.Store.SetSecretsManual(siteID, !on); err != nil {
		return err
	}
	if err := m.Apply(); err != nil || !on {
		return err
	}
	_, err := m.SweepSecrets(siteID)
	return err
}
