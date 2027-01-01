package sites

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Install puts an application on a domain of a site: its own, one of its
// subdomains or a new one. What the site's own web server can run (PHP, HTML,
// Laravel) stays in the site; anything else on a subdomain becomes a site of
// its own, with the subdomain as its name.

// SubSites are the sites on subdomains of this site's domains.
func (m *Manager) SubSites(site *store.Site) []store.Site {
	all, err := m.Store.Sites()
	if err != nil {
		return nil
	}
	parents := m.Parents(site)
	return slices.DeleteFunc(all, func(x store.Site) bool {
		return !slices.ContainsFunc(parents, func(p string) bool { return under(x.Domain, p) })
	})
}

// InstallTarget is an existing domain of a site; Busy says why nothing can be
// installed there ("" = it is free).
type InstallTarget struct {
	HostInfo
	Busy string
}

// InstallTargets lists the domains of a site.
func (m *Manager) InstallTargets(site *store.Site) []InstallTarget {
	hosts, err := m.Store.SiteHosts(site.ID)
	if err != nil {
		return nil
	}
	var out []InstallTarget
	for _, h := range m.Hosts(site) {
		t := InstallTarget{HostInfo: h}
		if err := m.installFree(site, hosts, h.ID, h.Host, h.Dir); err != nil {
			t.Busy = err.Error()
		}
		out = append(out, t)
	}
	return out
}

// installFree refuses a domain that already has something on it.
func (m *Manager) installFree(site *store.Site, hosts []store.SiteHost, id int64, host, dir string) error {
	if site.Suspended || id == 0 && site.DomainOff || slices.ContainsFunc(hosts, func(h store.SiteHost) bool { return h.ID == id && h.Stopped }) {
		return fmt.Errorf("%s e oprit: pornește-l întâi", host)
	}
	if id == 0 && site.Kind != "php" && site.Kind != "static" {
		return fmt.Errorf("pe %s rulează deja o aplicație: alege un subdomeniu", host)
	}
	if id == 0 && site.CMSStatus == "installing" {
		return fmt.Errorf("pe %s se instalează acum WordPress", host)
	}
	if d, err := m.Store.DomainDocker(site.ID, id); err == nil && (d.Mode != ModeWebsite || d.Build != "") {
		return fmt.Errorf("%s are un proiect Docker sau datele lui (secțiunea Docker)", host)
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if all, err := m.Store.Redirects(); err != nil {
		return err
	} else if all[site.ID][id].Target != "" {
		return fmt.Errorf("%s e redirecționat: oprește întâi redirecționarea din tab-ul Domenii", host)
	}
	if g, err := m.Store.SiteGit(site.ID); err == nil && (g.Target == dir || strings.HasPrefix(g.Target, dir+"/")) {
		return fmt.Errorf("deploy-ul din Git scrie în folderul lui %s", host)
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	return m.freshHost(site, fm, host, dir)
}

// InstallOpts is the form: Host is an existing domain of the site, or a new
// subdomain of it when New is set.
type InstallOpts struct {
	Host  string
	New   bool
	Admin bool // may make other sites
	CreateOpts
}

// Installed is where the application ended up. Host is set when it is in the
// site it was asked for.
type Installed struct {
	Site *store.Site
	Host string
}

var errAdminInstall = errors.New("doar administratorul instalează această aplicație: cere-i să o facă")

// Install returns a nil Site when nothing was done.
func (m *Manager) Install(ctx context.Context, siteID int64, o InstallOpts) (Installed, error) {
	var none Installed
	site, err := m.Store.Site(siteID)
	if err != nil {
		return none, err
	}
	hosts, err := m.Store.SiteHosts(siteID)
	if err != nil {
		return none, err
	}
	inside := o.Kind == "static" || site.Kind == "php" && (o.Kind == "php" || o.Kind == "laravel")
	check := o.CreateOpts // plan changes it
	if _, err := m.plan(&check); err != nil {
		return none, err
	}
	if o.New {
		if site.Suspended {
			return none, fmt.Errorf("%s e oprit: pornește-l întâi", site.Domain)
		}
		host, parent, err := m.checkNewHost(site, hosts, o.Host)
		if err != nil {
			return none, err
		}
		if parent == "" {
			return none, fmt.Errorf("%s nu e un subdomeniu al site-ului", host)
		}
		if !inside {
			if !o.Admin {
				return none, errAdminInstall
			}
			return m.installApart(ctx, site, hosts, host, parent, o.CreateOpts)
		}
		h, err := m.AddHost(ctx, siteID, host, false)
		if h == nil {
			return none, err
		}
		if o.Kind == "laravel" {
			err = errors.Join(err, m.StartLaravel(siteID, host, "install", LaravelOpts{}))
		}
		return Installed{site, host}, err
	}

	id, dir := int64(-1), ""
	if o.Host == site.Domain {
		id, dir = 0, site.DocRoot()
	}
	for _, h := range hosts {
		if h.Host == o.Host {
			id, dir = h.ID, h.DocRoot()
		}
	}
	if id < 0 {
		return none, errors.New("alege domeniul sau subdomeniul")
	}
	if inside && o.Kind != "laravel" && (id != 0 || site.Kind == o.Kind) {
		return none, fmt.Errorf("%s e deja pregătit pentru fișierele tale: urcă-le din Fișiere, prin SFTP sau din Git", o.Host)
	}
	if err := m.installFree(site, hosts, id, o.Host, dir); err != nil {
		return none, err
	}
	if inside && o.Kind == "laravel" {
		return Installed{site, o.Host}, m.StartLaravel(siteID, o.Host, "install", LaravelOpts{})
	}
	if !o.Admin {
		return none, errAdminInstall
	}
	if id == 0 {
		return m.installMain(ctx, site, hosts, o.CreateOpts)
	}
	parent := parentOf(site, hosts, o.Host)
	if parent == "" {
		parent = o.Host
	}
	// The subdomain leaves the site with its welcome page and comes back if
	// it can't have a site of its own.
	back := func(err error) (Installed, error) {
		h := hosts[slices.IndexFunc(hosts, func(h store.SiteHost) bool { return h.ID == id })]
		if _, _, _, herr := m.host(siteID, id); !errors.Is(herr, store.ErrNotFound) {
			return none, err
		}
		if _, berr := m.AddHost(ctx, siteID, o.Host, h.CFZone != ""); berr != nil {
			err = errors.Join(err, fmt.Errorf("%s nu a revenit în site: %w", o.Host, berr))
		}
		return none, err
	}
	if err := m.DeleteHost(ctx, siteID, id, true); err != nil {
		return back(err)
	}
	done, err := m.installApart(ctx, site, hosts, o.Host, parent, o.CreateOpts)
	if done.Site == nil {
		return back(err)
	}
	return done, err
}

// installApart makes a site on a subdomain, with the DNS and the clients of
// the site it is part of.
func (m *Manager) installApart(ctx context.Context, site *store.Site, hosts []store.SiteHost, host, parent string, o CreateOpts) (Installed, error) {
	zone := site.CFZone
	for _, h := range hosts {
		if parent != site.Domain && !under(parent, site.Domain) && h.Host == parent {
			zone = h.CFZone
		}
	}
	o.Domain, o.PanelAlias = host, false
	o.Cloudflare, o.CFProxied = zone != "", site.CFProxied
	made, err := m.Create(ctx, o)
	if made == nil {
		return Installed{}, err
	}
	if serr := m.Store.ShareSite(site.ID, made.ID); serr != nil {
		err = errors.Join(err, serr)
	}
	return Installed{Site: made}, err
}

// installMain puts an application on the site's own domain. The site keeps
// everything else: subdomains, DNS, e-mail, databases.
func (m *Manager) installMain(ctx context.Context, site *store.Site, hosts []store.SiteHost, o CreateOpts) (Installed, error) {
	var none Installed
	p, err := m.plan(&o)
	if err != nil {
		return none, err
	}
	if o.CMS == "wordpress" {
		dbs, err := m.Store.Databases(site.ID)
		if err != nil {
			return none, err
		}
		for _, d := range dbs {
			if strings.HasSuffix(d.Name, "_wp") {
				return none, fmt.Errorf("baza de date %s există deja: șterge-o întâi, dacă nu mai ai nevoie de ea", d.Name)
			}
		}
	}
	if o.Kind != site.Kind {
		mu, _ := gitLocks.LoadOrStore(site.ID, &sync.Mutex{})
		if !mu.(*sync.Mutex).TryLock() {
			return none, errors.New("un import, un deploy sau altă operație rulează deja pentru acest site")
		}
		err := m.setKind(site, hosts, o, p)
		mu.(*sync.Mutex).Unlock()
		if err != nil {
			return none, err
		}
	}
	o.Cloudflare = false // the domain is where it was
	return Installed{Site: site}, m.finish(ctx, site, o, p)
}

// setKind turns a PHP or static site that is still empty into another kind.
func (m *Manager) setKind(site *store.Site, hosts []store.SiteHost, o CreateOpts, p *createPlan) error {
	if site.Kind == "php" { // PHP stops on its other domains too
		for _, h := range hosts {
			if err := m.installFree(site, hosts, h.ID, h.Host, h.DocRoot()); err != nil {
				return fmt.Errorf("%s n-ar mai rula PHP, iar %w. Alege un subdomeniu pentru aplicație", h.Host, err)
			}
		}
	}
	if _, err := m.Store.SiteGit(site.ID); err == nil {
		return errors.New("site-ul are deja un deploy din Git: alege un subdomeniu pentru aplicație")
	}
	x := *site
	x.Kind, x.PHPVersion = o.Kind, ""
	if x.Kind == "php" {
		x.PHPVersion = m.PHPVersion
	}
	if err := m.fillApp(&x, o); err != nil {
		return err
	}
	var py store.SitePython
	if x.IsNative() {
		if err := samplePython(&o.Python); err != nil {
			return err
		}
		if err := m.checkPython(&x, &py, o.Python); err != nil {
			return err
		}
		py.SiteID, py.Stopped = x.ID, p.git != nil
	}
	if err := m.appDirs(&x, o); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var err error
	if x.IsApp() || x.IsNative() {
		if x.HostPort, err = m.freePort(); err != nil {
			return err
		}
		if x.Kind == "node" {
			x.ContainerPort = x.HostPort
		}
	}
	if x.IsNative() {
		if err := m.Store.SaveSitePython(&py); err != nil {
			return err
		}
	}
	if err := m.Store.SetSiteKind(&x); err != nil {
		return err
	}
	x.CMS, x.CMSStatus = "", ""
	if p.cloud {
		x.CMS, x.CMSStatus = cmsOpenCloud, cloudNew
	}
	if err := m.Store.SetSiteCMS(x.ID, x.CMS, x.CMSStatus); err != nil {
		if uerr := m.Store.SetSiteKind(site); uerr != nil {
			log.Printf("%s: %v", site.Domain, uerr)
		}
		return err
	}
	*site = x
	return nil
}

// appDirs makes the directories an application has besides public_html. They
// must be empty: an earlier application may have left its files.
func (m *Manager) appDirs(site *store.Site, o CreateOpts) error {
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	var dirs []string
	if site.Kind == "node" || site.IsNative() || site.AppSource == "git" {
		dirs = append(dirs, "app")
	}
	if site.Kind == "docker" && site.MountPath != "" {
		dirs = append(dirs, "data")
	}
	for _, d := range dirs {
		if err := fm.MakeDir(d); err != nil {
			return err
		}
		if ents, err := fm.ReadDir(d); err != nil {
			return err
		} else if len(ents) > 0 {
			return fmt.Errorf("folderul %s/ al site-ului nu e gol: mută sau șterge întâi fișierele din el", d)
		}
	}
	if site.IsNative() {
		if err := writePythonSample(m.OLS.SiteRoot(site.Domain)+"/app", o.Python.Sample); err != nil {
			return err
		}
	}
	return m.fillAppDirs(site)
}
