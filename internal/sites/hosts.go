package sites

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/validate"
)

// A site has its own domain and any number of further hosts: subdomains and
// other domains. Each is served from its own directory, public_html/<host>,
// by its own vhost, as the site's Linux user. PHP runs there only when the
// site itself is PHP; an application on a subdomain is a site of its own.

// under reports whether host is a subdomain of domain.
func under(host, domain string) bool { return strings.HasSuffix(host, "."+domain) }

// parentOf is the domain of the site that host is a subdomain of ("" = none:
// host is another domain).
func parentOf(site *store.Site, hosts []store.SiteHost, host string) string {
	parent := ""
	if under(host, site.Domain) {
		parent = site.Domain
	}
	for _, h := range hosts {
		if under(host, h.Host) && len(h.Host) > len(parent) {
			parent = h.Host
		}
	}
	return parent
}

// hostNames are the names a host answers on: a domain has www. too.
func hostNames(site *store.Site, hosts []store.SiteHost, host string) []string {
	return ols.Hosts(ols.Site{Domain: host, NoWWW: parentOf(site, hosts, host) != ""})
}

// takenBy says who uses one of the names already ("" = they are free).
func (m *Manager) takenBy(names ...string) (string, error) {
	list, err := m.Store.Sites()
	if err != nil {
		return "", err
	}
	all, err := m.Store.AllSiteHosts()
	if err != nil {
		return "", err
	}
	used := map[string]string{m.OLS.PanelHost: "panel", ols.WebmailHost(m.OLS.PanelHost): "webmail"}
	for i := range list {
		s := &list[i]
		mine := ols.Hosts(ols.Site{Domain: s.Domain})
		if s.PanelAlias {
			mine = append(append(mine, ols.PanelHosts(ols.Site{Domain: s.Domain})...), ols.WebmailHost(s.Domain))
		} else if m.ownWebmail(s) {
			mine = append(mine, ols.WebmailHost(s.Domain))
		}
		for _, h := range all[s.ID] {
			mine = append(mine, hostNames(s, all[s.ID], h.Host)...)
		}
		for _, n := range mine {
			used[n] = "site-ul " + s.Domain
		}
	}
	for _, n := range names {
		if by := used[n]; by != "" {
			return fmt.Sprintf("%s este deja folosit de %s", n, by), nil
		}
	}
	return "", nil
}

// checkNewHost refuses a name that the site cannot serve: one that is in use,
// or whose DNS leads elsewhere. It returns the name in its usual form and the
// site's domain it is a subdomain of ("" = none).
func (m *Manager) checkNewHost(site *store.Site, hosts []store.SiteHost, name string) (host, parent string, err error) {
	if host, err = validate.Domain(name); err != nil {
		return "", "", err
	}
	parent = parentOf(site, hosts, host)
	if parent != "" {
		recs, err := m.Store.DNSRecords(site.ID)
		if err != nil {
			return "", "", err
		}
		for _, r := range recs {
			// One that leads here already becomes the panel's own.
			if r.Name == host && isAddr(r.Type) && r.Content != m.PublicIP() {
				return "", "", fmt.Errorf("DNS-ul site-ului are deja o înregistrare %s pentru %s: șterge-o întâi (tab-ul DNS)", r.Type, host)
			}
		}
	}
	by, err := m.takenBy(hostNames(site, hosts, host)...)
	if err == nil && by != "" {
		err = errors.New(by)
	}
	return host, parent, err
}

// AddHost serves one more domain from the site, out of public_html/<host>.
// With cf, or when the parent domain is in Cloudflare, its DNS records are
// made there. A host returned with an error exists, but something is left
// to do.
func (m *Manager) AddHost(ctx context.Context, siteID int64, name string, cf bool) (*store.SiteHost, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, err
	}
	hosts, err := m.Store.SiteHosts(siteID)
	if err != nil {
		return nil, err
	}
	name, parent, err := m.checkNewHost(site, hosts, name)
	if err != nil {
		return nil, err
	}
	h := &store.SiteHost{SiteID: siteID, Host: name}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil, err
	}
	defer fm.Close()

	m.mu.Lock()
	by, err := m.takenBy(hostNames(site, hosts, name)...)
	if err == nil && by != "" {
		err = errors.New(by)
	}
	if err == nil {
		err = makeHostDir(fm, name, h.DocRoot())
	}
	if err == nil {
		err = m.Store.AddSiteHost(h)
	}
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}

	var problems []string
	for _, x := range hosts {
		cf = cf || x.Host == parent && x.CFZone != ""
	}
	if cf || parent == site.Domain && site.CFZone != "" {
		m.cfMu.Lock()
		err := m.syncHostDNS(ctx, site, append(hosts, *h), h, site.CFProxied)
		if err == nil {
			var res cfResult
			res, err = m.syncSiteLocked(ctx, siteID)
			err = errors.Join(err, res.err())
		}
		m.cfMu.Unlock()
		if err != nil {
			problems = append(problems, "DNS Cloudflare: "+err.Error())
		}
	}
	if err := m.Apply(); err != nil {
		problems = append(problems, "configurarea OLS: "+err.Error())
	}
	if m.SharedCert(name) == "" {
		m.sslSoon(certRoot(site, append(hosts, *h), name))
	}
	if len(problems) > 0 {
		return h, fmt.Errorf("%s a fost creat, dar: %s", name, strings.Join(problems, "; "))
	}
	return h, nil
}

// makeHostDir creates a served directory with a welcome page; one that
// already has files is used as it is.
func makeHostDir(fm *files.FM, host, dir string) error {
	if err := fm.MakeDir(dir); err != nil {
		return err
	}
	ents, err := fm.ReadDir(dir)
	if err != nil || len(ents) > 0 {
		return err
	}
	return fm.WriteText(dir+"/index.html", welcomePage(host))
}

// DeleteHost stops serving a host. Its directory stays unless withFiles.
func (m *Manager) DeleteHost(ctx context.Context, siteID, hostID int64, withFiles bool) error {
	site, hosts, h, err := m.host(siteID, hostID)
	if err != nil {
		return err
	}
	for _, x := range hosts {
		if parentOf(site, hosts, x.Host) == h.Host {
			return fmt.Errorf("șterge întâi subdomeniul %s", x.Host)
		}
	}
	if g, err := m.Store.SiteGit(siteID); err == nil && g.Target == h.DocRoot() {
		return fmt.Errorf("deploy-ul din Git scrie în %s: alege întâi alt director în tab-ul Git", g.Target)
	}
	if h.WebDir != "" {
		if err := m.dropLaravelCron(siteID, path.Join(h.DocRoot(), path.Dir(h.WebDir))); err != nil {
			return err
		}
	}
	if err := m.dropWPCron(siteID, h.DocRoot()); err != nil {
		return err
	}
	if m.Apps != nil {
		if err := m.dropDomainDocker(ctx, &dockerDomain{site: site, id: h.ID, host: h.Host, docRoot: h.DocRoot()}); err != nil {
			return err
		}
	}
	if err := m.Store.DeleteSiteHost(h.ID); err != nil {
		return err
	}
	for _, k := range []string{wpInfoKey(siteID, h.Host), wpAccessKey(siteID, h.Host)} {
		if err := m.Store.DropSettings(k); err != nil {
			log.Printf("%s: %v", h.Host, err)
		}
	}
	m.removeHostDNS(ctx, site, hosts, h)
	if err := m.Apply(); err != nil {
		return err
	}
	if err := m.forgetCerts(h.Host); err != nil {
		return err
	}
	if !withFiles {
		return nil
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	secrets, _ := m.Store.SiteSecrets(siteID)
	for _, x := range secrets {
		if strings.HasPrefix(x.Path, h.Host+"/") {
			_ = m.Store.DeleteSiteSecret(siteID, x.Path)
		}
	}
	return errors.Join(fm.Remove(h.DocRoot()), fm.Remove(files.MovedDir+"/"+h.Host))
}

// host loads one host of a site with the site and its other hosts.
func (m *Manager) host(siteID, hostID int64) (*store.Site, []store.SiteHost, *store.SiteHost, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, nil, nil, err
	}
	hosts, err := m.Store.SiteHosts(siteID)
	if err != nil {
		return nil, nil, nil, err
	}
	for i := range hosts {
		if hosts[i].ID == hostID {
			return site, hosts, &hosts[i], nil
		}
	}
	return nil, nil, nil, store.ErrNotFound
}

// syncHostDNS points a host's names at this server in Cloudflare. m.cfMu must
// be held.
func (m *Manager) syncHostDNS(ctx context.Context, site *store.Site, hosts []store.SiteHost, h *store.SiteHost, proxied bool) error {
	c, err := m.dns()
	if err != nil {
		return err
	}
	ip := net.ParseIP(m.PublicIP())
	if ip == nil {
		return errors.New("IP-ul public al serverului nu e setat (Setări)")
	}
	zone, _, err := c.ZoneFor(ctx, h.Host)
	if err != nil {
		return err
	}
	// Recorded first, so that deleting the host cleans up a partial result.
	h.CFZone = zone
	if err := m.Store.SetHostZone(h.ID, zone); err != nil {
		return err
	}
	return m.upsertNames(ctx, c, site.ID, zone, hostNames(site, hosts, h.Host), ip, proxied)
}

func (m *Manager) removeHostDNS(ctx context.Context, site *store.Site, hosts []store.SiteHost, h *store.SiteHost) {
	if h.CFZone == "" {
		return
	}
	c, err := m.dns()
	if err != nil {
		log.Printf("ștergere DNS %s: %v", h.Host, err)
		return
	}
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	released, _ := m.Store.ReleasedDNS(site.ID)
	for _, n := range hostNames(site, hosts, h.Host) {
		if released["auto:addr "+n] {
			continue
		}
		if err := c.DeleteOwned(ctx, h.CFZone, n); err != nil {
			log.Printf("ștergere DNS %s: %v", n, err)
		}
	}
}

// hostShared is the domain whose certificate a host uses instead of its own
// ("" = none). A subdomain prefers its domain's.
func (m *Manager) hostShared(h *store.SiteHost, isDomain bool) string {
	if h.SSL && isDomain {
		return ""
	}
	return m.SharedCert(h.Host)
}

// hostOLS is a host's vhost; so is the site's own, with the same PHP.
func (m *Manager) hostOLS(site *store.Site, hosts []store.SiteHost, h *store.SiteHost, so ols.Site) ols.Site {
	o := ols.Site{
		Domain: h.Host, SiteDomain: site.Domain, DocRoot: h.WebRoot(),
		Slug: site.Slug + "-h" + strconv.FormatInt(h.ID, 10), Kind: "static",
		NoWWW: parentOf(site, hosts, h.Host) != "", SSL: h.SSL,
		User: so.User, Suspended: site.Suspended || h.Stopped, Restart: site.RestartGen + h.RestartGen, Secrets: so.Secrets, Gate: so.Gate, BotRules: so.BotRules,
		WAFRules: so.WAFRules, WAFKey: so.WAFKey,
	}
	if site.Kind == "php" {
		o.Kind, o.PHPBinary, o.DisableFunctions = "php", so.PHPBinary, so.DisableFunctions
		o.PHPIniDir, o.PHPIniHash = so.PHPIniDir, so.PHPIniHash
		o.Cache = so.Cache
	}
	if by := m.hostShared(h, !o.NoWWW); by != "" {
		o.SSL, o.CertDomain = true, by
	}
	o.DenyPaths = m.denyPaths(site, h.WebRoot())
	return o
}

// denyPaths are the moved secrets that the web server must refuse by path,
// relative to a served directory (only with the shared sites user).
func (m *Manager) denyPaths(site *store.Site, docRoot string) []string {
	if m.SiteUsers != nil || site.SecretsManual {
		return nil
	}
	var out []string
	list, _ := m.Store.SiteSecrets(site.ID)
	for _, x := range list {
		if rel, ok := strings.CutPrefix(files.PublicDir+"/"+x.Path, docRoot+"/"); ok && !x.Public {
			out = append(out, rel)
		}
	}
	return out
}

// ensureDocRoots puts back a served directory that was deleted (SFTP,
// terminal): without it OpenLiteSpeed drops the vhost.
func (m *Manager) ensureDocRoots(site *store.Site, hosts []store.SiteHost) {
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return
	}
	defer fm.Close()
	dirs := []string{files.PublicDir}
	if site.DomainDir {
		dirs = append(dirs, site.DocRoot())
	}
	for _, h := range hosts {
		dirs = append(dirs, h.DocRoot())
	}
	for _, d := range dirs {
		if err := fm.MakeDir(d); err != nil {
			log.Printf("%s: %s: %v", site.Domain, d, err)
		}
	}
	webs := []string{site.WebDir, site.WebRoot()}
	for _, h := range hosts {
		webs = append(webs, h.WebDir, h.WebRoot())
	}
	for i := 0; i < len(webs); i += 2 {
		if webs[i] == "" {
			continue
		}
		if _, err := fm.Stat(webs[i+1]); err == nil {
			continue
		}
		if err := fm.Mkdir(webs[i+1]); err != nil {
			log.Printf("%s: %s: %v", site.Domain, webs[i+1], err)
		}
	}
}

// DocRoots are the served directories of a site, its own domain's first.
func (m *Manager) DocRoots(site *store.Site) []string {
	out := []string{site.DocRoot()}
	hosts, _ := m.Store.SiteHosts(site.ID)
	for _, h := range hosts {
		out = append(out, h.DocRoot())
	}
	return out
}

// UseDomainDir moves the files of a site made before every domain had its
// own directory from public_html to public_html/<domain>. The directories of
// the other hosts stay. It returns what the user should check afterwards.
func (m *Manager) UseDomainDir(siteID int64) (note string, err error) {
	gmu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !gmu.(*sync.Mutex).TryLock() {
		return "", errors.New("un deploy din Git rulează acum: încearcă după ce se termină")
	}
	defer gmu.(*sync.Mutex).Unlock()
	smu, _ := sweepLocks.LoadOrStore(siteID, &sync.Mutex{})
	smu.(*sync.Mutex).Lock()
	defer smu.(*sync.Mutex).Unlock()

	site, err := m.Store.Site(siteID)
	if err != nil {
		return "", err
	}
	if site.DomainDir {
		return "", errors.New("site-ul folosește deja " + site.DocRoot())
	}
	if site.CMSStatus == "installing" {
		return "", errors.New("WordPress se instalează acum: încearcă după ce se termină")
	}
	hosts, err := m.Store.SiteHosts(siteID)
	if err != nil {
		return "", err
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return "", err
	}
	defer fm.Close()
	dst := files.PublicDir + "/" + site.Domain
	if ents, err := fm.ReadDir(dst); err == nil && len(ents) > 0 {
		return "", fmt.Errorf("%s există deja și are fișiere: mută-le sau redenumește-l întâi", dst)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := fm.MakeDir(dst); err != nil {
		return "", err
	}
	stays := map[string]bool{site.Domain: true}
	for _, h := range hosts {
		stays[h.Host] = true
	}

	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		for _, f := range slices.Backward(undo) {
			err = errors.Join(err, f())
		}
		_ = fm.RemoveOne(dst)
	}()
	ents, err := fm.ReadDir(files.PublicDir)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		if stays[e.Name()] {
			continue
		}
		from, to := files.PublicDir+"/"+e.Name(), dst+"/"+e.Name()
		if err := fm.Rename(from, to); err != nil {
			return "", fmt.Errorf("mutarea %s: %w", from, err)
		}
		undo = append(undo, func() error { return fm.Rename(to, from) })
	}
	secrets, err := m.Store.SiteSecrets(siteID)
	if err != nil {
		return "", err
	}
	var moved []string
	for _, x := range secrets {
		if first, _, deep := strings.Cut(x.Path, "/"); deep && stays[first] {
			continue
		}
		moved = append(moved, x.Path)
		if x.Public {
			continue
		}
		old, now := x.Path, site.Domain+"/"+x.Path
		undo = append(undo, func() error { return fm.RebaseSecret(now, old, now) })
		if err := fm.RebaseSecret(old, now, now); err != nil {
			return "", fmt.Errorf("fișierul secret %s: %w", old, err)
		}
	}
	if err := m.Store.MoveToDomainDir(site, moved); err != nil {
		return "", err
	}
	undo = nil // the panel's records follow the files now
	if site.WebDir != "" {
		m.moveLaravelCron(siteID, path.Join(files.PublicDir, path.Dir(site.WebDir)), path.Join(dst, path.Dir(site.WebDir)))
		note = "Pentru fișierele încărcate în Laravel, apasă „Leagă storage” în pagina Laravel"
	}
	m.moveWPCron(siteID, files.PublicDir, dst)
	jobs, _ := m.Store.CronJobs(siteID)
	for _, j := range jobs {
		if strings.HasPrefix(j.Command, "cd '"+dst) {
			continue // Laravel's or WordPress's, just written
		}
		if strings.Contains(j.Command, files.PublicDir) {
			if note != "" {
				note += ". "
			}
			note += "Verifică job-urile cron: comenzile care conțin public_html/ trebuie să folosească " + dst + "/"
			break
		}
	}
	return note, m.applyMoved()
}

// applyMoved is Apply for a change that must not be undone when it fails.
func (m *Manager) applyMoved() error {
	if err := m.Apply(); err != nil {
		return fmt.Errorf("fișierele au fost mutate, dar configurarea OLS a eșuat: %w", err)
	}
	return nil
}

// HostInfo is one domain of a site as the panel shows it.
type HostInfo struct {
	ID     int64 // 0 = the site's own domain
	Host   string
	Names  []string
	Dir    string
	Sub    bool
	SSL    bool
	Shared string // the domain whose certificate it uses ("" = its own)
	Cert   Cert
	CFZone string
	// Stopped: visitors see the suspended page. WordPress: found in Dir.
	Stopped, WordPress bool
	// WebDir is the part of Dir that is served ("" = all): Laravel's public/.
	WebDir string
	// Redirect is where its visitors are sent (zero = nowhere).
	Redirect store.Redirect
}

// HostState is one domain of a site, for the menus that open, restart or
// stop it.
type HostState struct {
	ID      int64 // 0 = the site's own domain
	Host    string
	HTTPS   bool
	Stopped bool
}

// URL is the address of its home page.
func (h HostState) URL() string {
	if h.HTTPS {
		return "https://" + h.Host
	}
	return "http://" + h.Host
}

// HostStates lists a site's domains, its own first.
func (m *Manager) HostStates(siteID int64) ([]HostState, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, err
	}
	hosts, err := m.Store.SiteHosts(siteID)
	if err != nil {
		return nil, err
	}
	out := []HostState{{Host: site.Domain, HTTPS: site.SSL || m.SharedCert(site.Domain) != "", Stopped: site.Stopped()}}
	for _, h := range hosts {
		out = append(out, HostState{h.ID, h.Host, h.SSL || m.SharedCert(h.Host) != "", site.Suspended || h.Stopped})
	}
	return out, nil
}

// Hosts lists a site's domains, its own first.
func (m *Manager) Hosts(site *store.Site) []HostInfo {
	hosts, _ := m.Store.SiteHosts(site.ID)
	out := []HostInfo{{Host: site.Domain, Names: ols.Hosts(ols.Site{Domain: site.Domain, Wildcard: site.Wildcard}),
		Dir: site.DocRoot(), SSL: site.SSL, CFZone: site.CFZone, Stopped: site.Stopped(), WordPress: m.wordPressIn(site, site.DocRoot()), WebDir: site.WebDir}}
	if !site.SSL {
		out[0].Shared = m.SharedCert(site.Domain)
		out[0].SSL = out[0].Shared != ""
	}
	all, _ := m.Store.Redirects()
	out[0].Redirect = all[site.ID][0]
	st := m.sslStates()
	for i := range hosts {
		h := &hosts[i]
		names := hostNames(site, hosts, h.Host)
		x := HostInfo{ID: h.ID, Host: h.Host, Names: names, Dir: h.DocRoot(), SSL: h.SSL, CFZone: h.CFZone,
			Stopped: site.Suspended || h.Stopped, WordPress: m.wordPressIn(site, h.DocRoot()), WebDir: h.WebDir,
			Sub: parentOf(site, hosts, h.Host) != "", Redirect: all[site.ID][h.ID], Cert: m.cert(h.Host, site.ID, names, st)}
		x.Shared = m.hostShared(h, !x.Sub)
		x.SSL = x.SSL || x.Shared != ""
		out = append(out, x)
	}
	return out
}

// Parents are the domains of a site that can have subdomains here.
func (m *Manager) Parents(site *store.Site) []string {
	out := []string{site.Domain}
	hosts, _ := m.Store.SiteHosts(site.ID)
	for _, h := range hosts {
		if parentOf(site, hosts, h.Host) == "" {
			out = append(out, h.Host)
		}
	}
	return out
}

// IsSubdomain reports whether name is a subdomain of one of the site's domains.
func (m *Manager) IsSubdomain(site *store.Site, name string) bool {
	hosts, _ := m.Store.SiteHosts(site.ID)
	return parentOf(site, hosts, strings.ToLower(strings.TrimSpace(name))) != ""
}
