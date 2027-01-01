package sites

import (
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func toRedirect(r store.Redirect) ols.Redirect {
	return ols.Redirect{To: r.Target, Code: r.Code, KeepPath: r.KeepPath}
}

// SetRedirect sends the visitors of one domain of a site (0 = its own) to
// another address; a redirect without Target stops that. The files stay.
func (m *Manager) SetRedirect(siteID, hostID int64, r store.Redirect) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if hostID != 0 {
		if _, _, _, err := m.host(siteID, hostID); err != nil {
			return err
		}
	}
	old, err := m.Store.Redirects()
	if err != nil {
		return err
	}
	if r.Target != "" {
		if r.Target, err = ols.CheckRedirect(r.Target, r.KeepPath); err != nil {
			return err
		}
		if r.Code != 301 {
			r.Code = 302
		}
		if err := m.redirectLoop(site.ID, hostID, r.Target, old); err != nil {
			return err
		}
	}
	if err := m.Store.SetRedirect(siteID, hostID, r); err != nil {
		return err
	}
	if err := m.Apply(); err != nil {
		// What is saved must be what the web server does.
		return errors.Join(err, m.Store.SetRedirect(siteID, hostID, old[siteID][hostID]))
	}
	return nil
}

// redirectLoop refuses a target that leads back to the domain itself, also
// through other redirects of this server.
func (m *Manager) redirectLoop(siteID, hostID int64, target string, redirects map[int64]map[int64]store.Redirect) error {
	list, err := m.Store.Sites()
	if err != nil {
		return err
	}
	all, err := m.Store.AllSiteHosts()
	if err != nil {
		return err
	}
	type key struct{ site, host int64 }
	find := func(name string) (key, bool) {
		for i := range list {
			s := &list[i]
			if slices.Contains(ols.Hosts(ols.Site{Domain: s.Domain}), name) {
				return key{s.ID, 0}, true
			}
			for _, h := range all[s.ID] {
				if slices.Contains(hostNames(s, all[s.ID], h.Host), name) {
					return key{s.ID, h.ID}, true
				}
			}
		}
		return key{}, false
	}
	seen := map[key]bool{}
	for next := target; next != ""; {
		u, err := url.Parse(next)
		if err != nil || u.Port() != "" && u.Port() != "80" && u.Port() != "443" {
			return nil // another server
		}
		k, ok := find(u.Hostname())
		if !ok || seen[k] {
			return nil
		}
		if k == (key{siteID, hostID}) {
			if next == target {
				return fmt.Errorf("%s e chiar domeniul pe care îl redirecționezi: vizitatorii s-ar învârti la nesfârșit", u.Hostname())
			}
			return fmt.Errorf("adresa duce înapoi la acest domeniu, prin altă redirecționare (%s)", next)
		}
		seen[k] = true
		next = redirects[k.site][k.host].Target
	}
	return nil
}
