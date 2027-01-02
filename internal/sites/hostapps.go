package sites

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// HostApps is one domain of a site with what runs on it, for the menu and the
// header of its pages: a menu that offers what isn't there leads to errors.
type HostApps struct {
	HostState
	Dir, CFZone string
	Redirect    string
	// App: an application (Node.js, Python, Docker, proxy…) answers for it.
	App, PHP, WordPress, Laravel, Git, Docker bool
}

// HostApps looks at one domain of a site ("" or an unknown name = its own).
func (m *Manager) HostApps(site *store.Site, name string) HostApps {
	hosts, _ := m.Store.SiteHosts(site.ID)
	out := HostApps{HostState: HostState{Host: site.Domain, HTTPS: site.SSL || m.SharedCert(site.Domain) != "", Stopped: site.Stopped()},
		Dir: site.DocRoot(), CFZone: site.CFZone}
	web := site.WebDir
	for _, h := range hosts {
		if h.Host == name {
			out.HostState = HostState{h.ID, h.Host, h.SSL || m.SharedCert(h.Host) != "", site.Suspended || h.Stopped}
			out.Dir, out.CFZone, web = h.DocRoot(), h.CFZone, h.WebDir
		}
	}
	out.App = out.ID == 0 && site.IsProxied()
	if all, err := m.Store.Redirects(); err == nil {
		out.Redirect = all[site.ID][out.ID].Target
	}
	out.PHP = site.Kind == "php"
	for _, v := range m.DockerViews(context.Background(), site, false) {
		if v.HostID == out.ID {
			out.Docker = true
			out.PHP = out.PHP && !v.Whole()
		}
	}
	if site.Kind == "php" {
		r := m.WPRun(site)
		out.WordPress = m.wordPressIn(site, out.Dir) ||
			out.ID == 0 && site.CMS == "wordpress" && site.CMSStatus != "ok" ||
			r != nil && r.Host == out.Host && r.Running
		l := m.LaravelRun(site)
		out.Laravel = web != "" || l != nil && l.Host == out.Host && l.Running || len(m.laravelIn(site, out.Dir)) > 0
	}
	if g, err := m.Store.SiteGit(site.ID); err == nil {
		out.Git = m.GitHost(site, g.Target) == out.Host
	}
	return out
}

// laravelIn finds the projects of one domain. An old site's own directory
// holds the other domains' too, whose projects are not its own.
func (m *Manager) laravelIn(site *store.Site, dir string) []*laravel.Project {
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil
	}
	defer fm.Close()
	return m.ownLaravel(site, dir, laravel.Find(fm, dir))
}

func (m *Manager) ownLaravel(site *store.Site, dir string, found []*laravel.Project) []*laravel.Project {
	roots := m.DocRoots(site)
	return slices.DeleteFunc(found, func(p *laravel.Project) bool { return p.Dir != dir && slices.Contains(roots, p.Dir) })
}

// HostOfPath names the domain whose directory holds a path of the site; the
// site's own when no other does.
func (m *Manager) HostOfPath(site *store.Site, p string) string {
	hosts, _ := m.Store.SiteHosts(site.ID)
	for _, h := range hosts {
		if p = path.Clean(p); p == h.DocRoot() || strings.HasPrefix(p, h.DocRoot()+"/") {
			return h.Host
		}
	}
	return site.Domain
}

// GitHost names the domain that a Git target belongs to.
func (m *Manager) GitHost(site *store.Site, target string) string { return m.HostOfPath(site, target) }

// Family lists the sites under the same domain: the one that has it, then
// those on its subdomains.
func (m *Manager) Family(site *store.Site) []store.Site {
	all, err := m.Store.Sites()
	if err != nil {
		return nil
	}
	hosts, _ := m.Store.AllSiteHosts()
	root, top := *site, site.Domain
	for _, x := range all {
		if x.ID == site.ID {
			continue
		}
		names := []string{x.Domain}
		for _, h := range hosts[x.ID] {
			names = append(names, h.Host)
		}
		for _, n := range names {
			if under(site.Domain, n) && len(n) < len(top) {
				root, top = x, n
			}
		}
	}
	return append([]store.Site{root}, m.SubSites(&root)...)
}
