// Package sites ties together the store, the OLS renderer, MariaDB, SSL,
// app containers and Cloudflare DNS for the life cycle of one hosted site.
package sites

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"github.com/vadikonline1/shared-hosting/internal/av"
	"github.com/vadikonline1/shared-hosting/internal/bots"
	"github.com/vadikonline1/shared-hosting/internal/cms"
	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/gate"
	"github.com/vadikonline1/shared-hosting/internal/gitsync"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/services"
	"html"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/dbm"
	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/health"
	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/malware"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/opencloud"
	"github.com/vadikonline1/shared-hosting/internal/outmail"
	"github.com/vadikonline1/shared-hosting/internal/siteusers"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/validate"
	"github.com/vadikonline1/shared-hosting/internal/vulnscan"
	"github.com/vadikonline1/shared-hosting/internal/waf"
	"os/user"
)

// Settings keys kept in the panel database.
const (
	SettingCFToken  = "cloudflare_token"
	SettingPublicIP = "public_ip"
)

type Manager struct {
	Store *store.Store
	OLS   *ols.Renderer
	DB    dbm.Admin
	// PG manages PostgreSQL databases; nil when PostgreSQL isn't installed.
	PG         dbm.Admin
	SSL        ssl.Issuer
	PHPVersion string
	// LSWSDir is where lsphpXY/ live (/usr/local/lsws); used to find the
	// other installed PHP versions. Empty: only PHPVersion is offered.
	LSWSDir string

	// Apps (nil Apps disables node/docker sites).
	Apps        Containers
	AppsNetwork string // docker NetworkMode for app containers (dev); empty = publish on 127.0.0.1
	PortMin     int
	PortMax     int
	AppsUser    string // Unix user the rootless daemon runs as, for ACLs on app dirs
	// CloudReady asks an OpenCloud at host:port for its version (nil = over HTTP).
	CloudReady func(ctx context.Context, addr string) (version string, ok bool)
	// CloudLogin tries the administrator's password there (nil = over HTTP).
	CloudLogin func(ctx context.Context, addr, password string) bool
	HostSites  string // SitesRoot as the Docker daemon sees it (dev); empty = same

	// Backups is nil when restic is not available.
	Backups *Backups

	// Notify sends an admin notification (e-mail, Telegram); may be nil.
	Notify func(subject, body string)

	// Git deploys sites from repositories; nil when git is missing.
	// GitWork keeps the shallow clones (panel-private).
	Git     *gitsync.Git
	GitWork string
	// Compose runs docker compose for Docker sites built from Git.
	Compose *docker.Compose

	webmail webmailLogins // mailboxes opened from the panel

	// Services starts the system services that apps and mail need, and
	// stops them when unused; nil without systemd.
	Services *services.Controller

	// Python runs the Python and Rust sites; nil disables them.
	Python *Python

	// PHPIniDir is where each PHP site's extensions and php.ini values are
	// written; "" turns the feature off.
	PHPIniDir string
	// PageCacheDir holds the pages OLS keeps for each site ("" = no page
	// cache). WebAddr and WebTLSAddr are where OLS answers (tests).
	PageCacheDir        string
	WebAddr, WebTLSAddr string
	purges              sync.Map // one-time purge orders
	// WordPress installs the "CMS" sites; nil disables them. PHPDBHost is
	// DB_HOST as the sites' PHP reaches MariaDB.
	WordPress *cms.WordPress
	PHPDBHost string
	// SiteDB opens a MariaDB database with its own account, as the site
	// does; nil disables the import of WordPress backups.
	SiteDB func(name, user, password string) (*sql.DB, error)

	// RunSite runs a script as the site's Linux user, in the web terminal's
	// closed session; RunSiteOff says why it can't now ("" = it can). nil
	// disables Laravel, whose commands need it. Composer is its installer.
	RunSite    func(ctx context.Context, site *store.Site, script string, out io.Writer) error
	RunSiteOff func() string
	Composer   *laravel.Composer
	// WPCLI runs in the sites the same way, for the WordPress page.
	WPCLI *cms.WPCLI

	// AV scans uploaded files (ClamAV); nil or empty = off.
	AV *av.Scanner

	// Cron: the jobs file read by the cron daemon (runs as the sites user).
	CronFile    string
	CronPathExt string // prepended to PATH for jobs, e.g. the lsphp bin dir

	// Mail is nil when the mail server is not installed. MailHost is the
	// server hostname (PTR, and the MX of domains without mail.<domain>).
	Mail     *mail.Dir
	MailHost string

	// DNS returns a Cloudflare client for a token (replaceable in tests).
	DNS func(token string) DNSProvider
	// DefaultIP is used for DNS records until one is saved in Settings.
	DefaultIP string

	// LocalDNS writes the zones served by this server's BIND (sites without
	// Cloudflare); nil when BIND isn't installed. OnDNSPorts runs when the
	// first zone appears or the last one goes (port 53 in the firewall).
	// SiteUsers gives every site its own Linux user and /home/<domain>
	// (through root's hpanel-siteusers unit); nil = all sites share the
	// sites user (hpsites).
	SiteUsers *siteusers.Client

	// Malware talks to Linux Malware Detect (root); nil or not installed = off.
	Malware *malware.Client

	// OutQueue reads and changes Exim's queue (mail held for quarantined
	// sites); nil when the mail server isn't installed.
	OutQueue *outmail.Queue
	// AdminMail is the only address that gets mail sent without a login.
	AdminMail string
	// EximLog is Exim's main log, the source of the mail journal ("" = off).
	EximLog string

	LocalDNS   *dnszone.Writer
	OnDNSPorts func()

	// ACMEEmail is the contact given at install time, used for the accounts
	// at the certificate authorities until one is saved in Settings.
	ACMEEmail string
	// Resolve looks up a host name's addresses; nil = the system resolver.
	Resolve func(ctx context.Context, host string) ([]string, error)
	// ResolveTXT is the same for TXT records.
	ResolveTXT func(ctx context.Context, name string) ([]string, error)
	sslMu      sync.Mutex // one certificate at a time
	stateMu    sync.Mutex // SettingSSLState, hostChecks
	hostChecks map[string]hostCheck
	kickNew    sync.Once
	kicks      chan struct{} // wakes SSLLoop

	// Health loads the sites' pages (nil = the real checks).
	Health   *health.Prober
	healthMu sync.Mutex // one round of checks at a time

	// CertReport is what root found in the server's files; writing to
	// CertRequest asks for a new search. Empty = off.
	CertReport, CertRequest string

	// VulnSources are the vulnerability databases; nil = no scanner.
	VulnSources *vulnscan.Sources
	gateDay     atomic.Int64 // day of the cookies in the web server
	// NotifyUser tells one panel user, on the channels they chose; PanelURL is the panel's address in
	// those messages.
	NotifyUser func(u store.User, subject, body string)
	PanelURL   string
	vulnMu     sync.Mutex // one scan at a time

	mu       sync.Mutex // serialises config rendering and port allocation
	dnsMu    sync.Mutex
	dnsZones int // zones written last time (-1 before the first write)

	cfRulesMu sync.Mutex // one change of Cloudflare's rules at a time
	wpMu      sync.Mutex // one change of a WordPress access list at a time
	cfMu      sync.Mutex // one change of Cloudflare's records at a time
	cfStMu    sync.Mutex
	cfStates  map[int64]CFState
	cfZones   atomic.Int64
	cfKickNew sync.Once
	cfKick    chan struct{} // wakes CFSyncLoop
}

func (m *Manager) upstream(s *store.Site) string {
	switch {
	case s.Kind == "proxy":
		return s.Upstream
	case s.IsNative():
		return "127.0.0.1:" + strconv.Itoa(s.HostPort)
	case s.IsApp() && m.AppsNetwork != "":
		return "127.0.0.1:" + strconv.Itoa(s.ContainerPort)
	case s.IsApp():
		return "127.0.0.1:" + strconv.Itoa(s.HostPort)
	}
	return ""
}

func (m *Manager) toOLS(s store.Site) ols.Site {
	o := ols.Site{Domain: s.Domain, Slug: s.Slug, Kind: s.Kind, PanelAlias: s.PanelAlias, Webmail: m.ownWebmail(&s), SSL: s.SSL, Upstream: m.upstream(&s), Wildcard: s.Wildcard,
		Cloud: IsCloud(&s), Suspended: s.Stopped(), Restart: s.RestartGen + s.DomainGen, User: m.siteUser(&s), Secrets: !s.SecretsManual,
		BotRules: bots.Rules(m.BotSet(&s)), DocRoot: s.WebRoot(), DenyPaths: m.denyPaths(&s, s.WebRoot())}
	if !o.SSL {
		if by := m.SharedCert(s.Domain); by != "" {
			o.SSL, o.CertDomain = true, by
		}
	}
	o.WAFKey, o.WAFRules = s.Slug, waf.SiteRules(s.Slug, m.WAFMode(&s), mayBeWordPress(&s), waf.ParseSkips(s.WAFSkip))
	if s.Kind == "php" {
		o.PHPBinary = m.phpBinary(s.PHPVersion)
		if disableOK(s.DisableFunctions) {
			o.DisableFunctions = s.DisableFunctions
		}
	}
	return o
}

// phpBinary returns the lsphp binary for a site's version, or "" for the
// server default (also when that version was uninstalled).
func (m *Manager) phpBinary(v string) string {
	if v == "" || v == m.PHPVersion || m.LSWSDir == "" {
		return ""
	}
	b := ols.PHPBinaryFor(m.LSWSDir, v)
	if _, err := os.Stat(b); err != nil {
		return ""
	}
	return b
}

// PHPVersions lists the PHP versions a site can use, newest first.
func (m *Manager) PHPVersions() []string {
	var out []string
	if m.LSWSDir != "" {
		out = ols.PHPVersions(m.LSWSDir)
	}
	if !slices.Contains(out, m.PHPVersion) {
		out = append([]string{m.PHPVersion}, out...)
	}
	return out
}

// DisableFunctionsHardened is the suggested disable_functions value: no
// shell or process control from PHP.
const DisableFunctionsHardened = "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,dl"

var fnNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)

// disableOK accepts "" or up to 100 comma-separated PHP function names.
func disableOK(v string) bool {
	if v == "" {
		return true
	}
	parts := strings.Split(v, ",")
	if len(parts) > 100 {
		return false
	}
	for _, p := range parts {
		if !fnNameRe.MatchString(p) {
			return false
		}
	}
	return true
}

// SetPHP changes a PHP site's version and disable_functions.
func (m *Manager) SetPHP(id int64, version, disable string) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if site.Kind != "php" {
		return fmt.Errorf("site-ul nu e PHP")
	}
	if !slices.Contains(m.PHPVersions(), version) {
		return fmt.Errorf("versiunea PHP %q nu e instalată pe server", version)
	}
	var fns []string
	for _, f := range strings.FieldsFunc(strings.ToLower(disable), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		if !slices.Contains(fns, f) {
			fns = append(fns, f)
		}
	}
	disable = strings.Join(fns, ",")
	if !disableOK(disable) {
		return fmt.Errorf("disable_functions: nume de funcții separate prin virgulă (litere, cifre, _), maxim 100")
	}
	if err := m.Store.SetSitePHP(id, version, disable); err != nil {
		return err
	}
	if err := m.WriteCron(); err != nil {
		return err
	}
	return m.Apply()
}

// Apply re-renders the OLS config from the store and requests a reload.
func (m *Manager) Apply() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.Store.Sites()
	if err != nil {
		return err
	}
	py, err := m.Store.SitePythons()
	if err != nil {
		return err
	}
	hosts, err := m.Store.AllSiteHosts()
	if err != nil {
		return err
	}
	rows, err := m.Store.DomainDockers(0)
	if err != nil {
		return err
	}
	dock := map[int64][]store.DomainDocker{}
	for _, d := range rows {
		dock[d.SiteID] = append(dock[d.SiteID], d)
	}
	if err := m.writePython(all, py); err != nil {
		return fmt.Errorf("aplicațiile Python și Rust: %w", err)
	}
	redirects, err := m.Store.Redirects()
	if err != nil {
		return err
	}
	php := m.writePHP(all)
	now, guarded := time.Now(), m.gateKeys()
	var list []ols.Site
	for _, s := range all {
		o := m.toOLS(s)
		o.PHPIniDir, o.PHPIniHash = php[s.ID].Path, php[s.ID].Hash
		var h string
		o.Cache, h = m.writeCache(&s, php[s.ID])
		o.PHPIniHash += h
		if k := guarded[s.ID]; k != "" {
			o.Gate = gate.Values(k, now)
		}
		if p, ok := py[s.ID]; ok {
			o.StaticDir, o.MediaDir = p.StaticDir, p.MediaDir
			m.makePublicDirs(s.Domain, p)
		}
		m.ensureDocRoots(&s, hosts[s.ID])
		if !s.DomainDir && o.Upstream == "" {
			// Inside the site's own directory, but not part of its site.
			for _, h := range hosts[s.ID] {
				o.DenyDirs = append(o.DenyDirs, h.Host)
			}
		}
		main := m.withDocker(o, dock[s.ID], 0, s.DocRoot())
		main.Redirect = toRedirect(redirects[s.ID][0])
		main.WPAllow, main.WPXMLRPC = m.wpAllow(s.ID, s.Domain)
		list = append(list, main)
		for i := range hosts[s.ID] {
			x := &hosts[s.ID][i]
			h := m.withDocker(m.hostOLS(&s, hosts[s.ID], x, o), dock[s.ID], x.ID, x.DocRoot())
			h.WPAllow, h.WPXMLRPC = m.wpAllow(s.ID, x.Host) // each domain has its own WordPress
			h.Redirect = toRedirect(redirects[s.ID][x.ID])
			list = append(list, h)
		}
	}
	if err := m.OLS.RenderAll(list); err != nil {
		return err
	}
	if err := m.OLS.Reload(); err != nil {
		return err
	}
	m.gateDay.Store(gate.Day(now))
	m.syncLocalDNSLogged() // host names follow site changes
	m.writeOutmailLogged() // sites added or removed
	return nil
}

// welcomeHTML needs nothing from the network, so it works on any new site.
//
//go:embed welcome.html
var welcomeHTML string

// welcomePage is the first page of a new site or host. It is public, so it
// says nothing about where the files are kept.
func welcomePage(domain string) string {
	return strings.NewReplacer(
		"{{domain}}", html.EscapeString(domain),
		"{{length}}", strconv.Itoa(len(domain)), // sizes the name to fit the screen
	).Replace(welcomeHTML)
}

// CreateOpts is everything the "new site" form can set.
type CreateOpts struct {
	Domain     string
	Kind       string // php, static, proxy, node, docker, python, rust
	PanelAlias bool

	Upstream      string // proxy
	NodeVersion   string // node: 20, 22, 24
	Image         string // docker
	Cmd           string // node/docker
	ContainerPort int    // docker
	Env           string // node/docker
	MountPath     string // docker

	Cloudflare bool
	CFProxied  bool

	Python PythonOpts // python, rust

	// From Git: the repository is deployed into app/ and, for Docker, built
	// (compose file or Dockerfile).
	AppSource  string // "git" or "" (image)
	GitURL     string
	GitBranch  string
	GitToken   string
	WebService string

	// CMS "wordpress": a PHP site with WordPress installed and configured.
	CMS      string
	CMSAdmin cms.Admin
}

var kinds = map[string]bool{"php": true, "static": true, "proxy": true, "node": true, "docker": true, "python": true, "rust": true}

// createPlan is what a checked CreateOpts starts besides the site itself.
type createPlan struct {
	cloud, laravel bool
	git            *GitOpts
}

// plan checks what is to be installed and brings o to its usual form.
func (m *Manager) plan(o *CreateOpts) (*createPlan, error) {
	if o.Kind == "cms" {
		o.Kind = "php"
		if o.CMS == "" {
			o.CMS = "wordpress"
		}
	}
	if o.Kind == "laravel" {
		o.Kind, o.CMS = "php", "laravel"
	}
	if !kinds[o.Kind] && o.Kind != cmsOpenCloud {
		return nil, errors.New("tip de site necunoscut")
	}
	cloud := o.Kind == cmsOpenCloud
	if cloud {
		if m.Apps == nil {
			return nil, ErrNoApps
		}
		// Only the site: OpenCloud is installed from its page.
		*o = CreateOpts{Domain: o.Domain, Kind: "docker", PanelAlias: o.PanelAlias, Cloudflare: o.Cloudflare, CFProxied: o.CFProxied,
			Image: opencloud.Defaults().Image(), ContainerPort: opencloud.Port}
	}
	install := o.CMS == "laravel" // cms is set once it is installed
	if install {
		if o.Kind != "php" {
			return nil, errors.New("Laravel merge doar în site-uri PHP")
		}
		if off := m.LaravelOff(&store.Site{Kind: "php"}); off != "" {
			return nil, errors.New(off)
		}
		o.CMS = ""
	}
	if o.CMS != "" {
		if o.CMS != "wordpress" || o.Kind != "php" {
			return nil, errors.New("platformă CMS necunoscută")
		}
		if m.WordPress == nil || m.DB == nil {
			return nil, errors.New("instalarea WordPress nu e disponibilă pe acest server")
		}
		if err := o.CMSAdmin.Validate(); err != nil {
			return nil, err
		}
	}
	var gitOpts *GitOpts
	if o.AppSource == "git" {
		if o.Kind != "docker" && o.Kind != "python" && o.Kind != "rust" {
			return nil, errors.New("sursa Git la creare e pentru site-urile Docker, Python și Rust")
		}
		if m.Git == nil {
			return nil, errors.New("git nu e instalat pe server")
		}
		gitOpts = &GitOpts{URL: o.GitURL, Mode: "branch", Branch: o.GitBranch, Token: o.GitToken, Target: "app", Keep: ".env data"}
		if o.Kind == "python" {
			gitOpts.Keep, o.Python.Sample = PythonGitKeep, ""
		}
		if o.Kind == "rust" {
			gitOpts.Keep, o.Python.Sample = RustGitKeep, ""
		}
		r := gitsync.Repo{URL: gitOpts.URL, Mode: "branch", Branch: gitOpts.Branch, Token: gitOpts.Token}
		if err := r.Validate(); err != nil {
			return nil, err
		}
	}
	return &createPlan{cloud, install, gitOpts}, nil
}

func (m *Manager) Create(ctx context.Context, o CreateOpts) (*store.Site, error) {
	d, err := validate.Domain(o.Domain)
	if err != nil {
		return nil, err
	}
	if d == m.OLS.PanelHost {
		return nil, errors.New("acest domeniu este folosit de panel")
	}
	p, err := m.plan(&o)
	if err != nil {
		return nil, err
	}
	if by, err := m.takenBy(d, "www."+d); err != nil {
		return nil, err
	} else if by != "" {
		return nil, errors.New(by)
	}
	site := &store.Site{Domain: d, Kind: o.Kind, PanelAlias: o.PanelAlias, DomainDir: true}
	if o.Kind == "php" {
		site.PHPVersion = m.PHPVersion
	}
	if err := m.fillApp(site, o); err != nil {
		return nil, err
	}

	slug, err := m.uniqueSlug(validate.SiteSlug(d))
	if err != nil {
		return nil, err
	}
	site.Slug = slug
	var py store.SitePython
	if site.IsNative() {
		if err := samplePython(&o.Python); err != nil {
			return nil, err
		}
		if err := m.checkPython(site, &py, o.Python); err != nil {
			return nil, err
		}
		py.Stopped = p.git != nil // until the code is here
	}

	root := m.OLS.SiteRoot(d)
	if _, err := os.Lstat(root); err == nil {
		return nil, fmt.Errorf("directorul %s există deja", root)
	}
	if m.SiteUsers != nil {
		// Root creates hp_<slug> and the empty site directory.
		if err := m.SiteUsers.Create(d, slug); err != nil {
			return nil, fmt.Errorf("utilizatorul site-ului: %w", err)
		}
	}
	err = m.makeDirs(site)
	if err == nil && site.IsNative() {
		err = writePythonSample(filepath.Join(root, "app"), o.Python.Sample)
	}
	if err != nil {
		m.removeRoot(site)
		return nil, err
	}

	m.mu.Lock()
	if site.IsApp() || site.IsNative() {
		if site.HostPort, err = m.freePort(); err != nil {
			m.mu.Unlock()
			m.removeRoot(site)
			return nil, err
		}
		if site.Kind == "node" {
			site.ContainerPort = site.HostPort
		}
	}
	err = m.Store.CreateSite(site)
	if err == nil && p.cloud {
		site.CMS, site.CMSStatus = cmsOpenCloud, cloudNew
		if err = m.Store.SetSiteCMS(site.ID, site.CMS, site.CMSStatus); err != nil {
			_ = m.Store.DeleteSite(site.ID)
		}
	}
	if err == nil && site.IsNative() {
		py.SiteID = site.ID
		if err = m.Store.SaveSitePython(&py); err != nil {
			_ = m.Store.DeleteSite(site.ID)
		}
	}
	m.mu.Unlock()
	if err != nil {
		m.removeRoot(site)
		return nil, err
	}

	return site, m.finish(ctx, site, o, p)
}

// finish starts what was asked for on a site that was just recorded. The site
// exists: failures are reported, not undone.
func (m *Manager) finish(ctx context.Context, site *store.Site, o CreateOpts, p *createPlan) error {
	var problems []string
	if p.git != nil {
		// Fetch, build and start in the background; the result shows in the
		// site's Git section.
		if err := m.SaveGit(site.ID, *p.git); err != nil {
			problems = append(problems, "Git: "+err.Error())
		} else {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
				defer cancel()
				if _, err := m.DeployGit(ctx, site.ID); err != nil {
					log.Printf("git %s: %v", site.Domain, err)
				} else if site.IsNative() {
					if err := m.PythonAction(site.ID, "start"); err != nil {
						log.Printf("aplicație %s: %v", site.Domain, err)
					}
				}
			}()
		}
	} else if site.IsApp() && !p.cloud {
		if err := m.Deploy(ctx, site.ID); err != nil {
			problems = append(problems, "pornirea aplicației: "+err.Error())
		}
	}
	if o.Cloudflare {
		if err := m.SyncDNS(ctx, site.ID, o.CFProxied); err != nil {
			problems = append(problems, "DNS Cloudflare: "+err.Error())
		}
	}
	if err := m.Apply(); err != nil {
		problems = append(problems, "configurarea OLS: "+err.Error())
	}
	m.sslSoon(site.Domain)
	if o.CMS != "" {
		site.CMS, site.CMSStatus = o.CMS, "installing"
		_ = m.Store.SetSiteCMS(site.ID, site.CMS, site.CMSStatus)
		go m.installWordPress(site.ID, o.CMSAdmin)
	}
	if p.laravel {
		if err := m.StartLaravel(site.ID, site.Domain, "install", LaravelOpts{}); err != nil {
			problems = append(problems, "Laravel: "+err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("site creat, dar: %s", strings.Join(problems, "; "))
	}
	return nil
}

func (m *Manager) makeDirs(site *store.Site) error {
	root := m.OLS.SiteRoot(site.Domain)
	dirs := []string{root, filepath.Join(root, "public_html"), filepath.Join(root, site.DocRoot()), filepath.Join(root, "logs"), filepath.Join(root, "tmp"), filepath.Join(root, "backup")}
	if site.Kind == "node" || site.IsNative() || site.AppSource == "git" {
		dirs = append(dirs, filepath.Join(root, "app"))
	}
	if site.Kind == "docker" && site.MountPath != "" {
		dirs = append(dirs, filepath.Join(root, "data"))
	}
	// SitesRoot is setgid to the sites group (installer), so new dirs get
	// that group; set the bit again so it propagates further down.
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o775); err != nil {
			return err
		}
		if dir == root && m.SiteUsers != nil {
			continue // owned by the site user (root set it up)
		}
		if err := os.Chmod(dir, 0o775|os.ModeSetgid); err != nil {
			return err
		}
	}
	if err := m.preparePrivate(site); err != nil {
		// Outside public_html it is not served anyway; SecretsLoop closes it
		// again and moves nothing there until that works.
		log.Printf("%s: private_html: %v", site.Domain, err)
	}
	if err := os.WriteFile(filepath.Join(root, site.DocRoot(), "index.html"), []byte(welcomePage(site.Domain)), 0o664); err != nil {
		return err
	}
	return m.fillAppDirs(site)
}

// fillAppDirs puts the sample application where it goes and lets the
// containers in.
func (m *Manager) fillAppDirs(site *store.Site) error {
	root := m.OLS.SiteRoot(site.Domain)
	switch site.Kind {
	case "node":
		if err := writeNodeSample(filepath.Join(root, "app"), site.Domain); err != nil {
			return err
		}
		m.grantApps(filepath.Join(root, "app"))
	case "docker":
		if site.MountPath != "" {
			m.grantApps(filepath.Join(root, "data"))
		}
		if site.AppSource == "git" {
			m.grantApps(filepath.Join(root, "app"))
		}
	}
	return nil
}

// grantApps lets the rootless Docker user (container root) write an app
// directory, and keeps everything created inside it writable for the panel,
// through default POSIX ACLs. The panel owns the directory, so no root is
// needed. Without setfacl the app can still read its files.
func (m *Manager) grantApps(dir string) {
	if m.AppsUser == "" {
		return
	}
	spec := fmt.Sprintf("u:%s:rwX,d:u:%s:rwX,g::rwX,d:g::rwX,d:u::rwX", m.AppsUser, m.AppsUser)
	if out, err := exec.Command("setfacl", "-R", "-m", spec, dir).CombinedOutput(); err != nil {
		log.Printf("setfacl %s: %v %s", dir, err, out)
	}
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

// Delete removes the site's container, DNS records, databases, config,
// certificate and files.
func (m *Manager) Delete(ctx context.Context, id int64) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if site.BuildKind == "compose" {
		if err := m.composeAction(ctx, site, "down"); err != nil {
			log.Printf("compose down %s: %v", site.Domain, err)
		}
	} else if IsCloud(site) && !CloudInstalled(site) {
		// Nothing runs, and Docker may be off. A failed attempt left files.
		if _, busy := cloudRuns.Load(id); busy {
			return errors.New("OpenCloud se instalează acum: încearcă după ce se termină")
		}
	} else if site.IsApp() && m.Apps != nil {
		if err := m.Apps.Remove(ctx, containerName(site)); err != nil {
			return fmt.Errorf("oprire container: %w", err)
		}
	}
	if IsCloud(site) && m.Cloud(site).Run != nil && m.SiteUsers == nil {
		if err := m.openCloudFiles(ctx, site); err != nil { // or the panel can't delete them
			log.Printf("opencloud %s: %v", site.Domain, err)
		}
	}
	if doms, err := m.dockerDomains(site); err != nil {
		return err
	} else if m.Apps != nil {
		for i := range doms {
			if err := m.dropDomainDocker(ctx, &doms[i]); err != nil {
				return err
			}
		}
	}
	m.deleteSiteMail(ctx, site)
	hosts, err := m.Store.SiteHosts(id)
	if err != nil {
		return err
	}
	dropDNS := m.cfRemoval(site, hosts)
	dbs, err := m.Store.Databases(id)
	if err != nil {
		return err
	}
	for _, d := range dbs {
		adm, err := m.dbAdmin(&d)
		if err == nil {
			err = dropDatabase(ctx, adm, &d)
		}
		if err != nil {
			return fmt.Errorf("ștergere bază %s: %w", d.Name, err)
		}
	}
	if err := m.Store.DeleteSite(id); err != nil {
		return err
	}
	m.forgetWP(id)
	if IsCloud(site) { // it holds passwords
		if err := m.Store.SetSetting(cloudKey(id), ""); err != nil {
			log.Printf("opencloud %s: %v", site.Domain, err)
		}
	}
	dropDNS(ctx)
	if err := m.WriteCron(); err != nil {
		log.Printf("cron: %v", err)
	}
	if err := m.Apply(); err != nil {
		return err
	}
	if site.IsNative() && m.Python != nil {
		m.waitPythonGone(ctx, site.Domain)
	}
	// The domain passed validation when it was stored, so root is a direct
	// child of SitesRoot; check again before removing anything.
	root := m.OLS.SiteRoot(site.Domain)
	if filepath.Dir(root) != filepath.Clean(m.OLS.SitesRoot) || strings.Contains(site.Domain, "/") {
		return errors.New("cale de site neașteptată, nu șterg fișierele")
	}
	names := []string{site.Domain}
	for _, h := range hosts {
		names = append(names, h.Host)
	}
	if err := m.forgetCerts(names...); err != nil {
		log.Printf("ssl %s: %v", site.Domain, err)
	}
	m.forgetPages(site) // another site may get the same name
	if m.SiteUsers != nil {
		return m.SiteUsers.Delete(site.Domain, site.Slug)
	}
	return os.RemoveAll(root)
}

// siteUser is the Linux user a site's PHP and cron run as ("" = the
// shared sites user).
func (m *Manager) siteUser(s *store.Site) string {
	if m.SiteUsers == nil {
		return ""
	}
	return siteusers.UserName(s.Slug)
}

// EnsureSiteUsers creates the users and directories missing for existing
// sites (moving them from the shared layout). Run at start-up, before
// Apply. It returns the app sites that were set up now: their containers
// mount the old paths and must be deployed again.
func (m *Manager) EnsureSiteUsers() (redeploy []int64) {
	if m.SiteUsers == nil {
		return nil
	}
	list, err := m.Store.Sites()
	if err != nil {
		return nil
	}
	for _, s := range list {
		name := siteusers.UserName(s.Slug)
		if _, err := user.Lookup(name); err == nil {
			if fi, err := os.Stat(m.OLS.SiteRoot(s.Domain)); err == nil && fi.IsDir() {
				continue
			}
		}
		if err := m.SiteUsers.Create(s.Domain, s.Slug); err != nil {
			log.Printf("utilizatorul site-ului %s: %v", s.Domain, err)
			continue
		}
		log.Printf("site %s: utilizator %s, director %s", s.Domain, name, m.OLS.SiteRoot(s.Domain))
		if s.IsApp() && (!IsCloud(&s) || CloudInstalled(&s)) {
			redeploy = append(redeploy, s.ID)
		}
	}
	return redeploy
}

// removeRoot undoes a site directory after a failed creation.
func (m *Manager) removeRoot(site *store.Site) {
	if m.SiteUsers != nil {
		if err := m.SiteUsers.Delete(site.Domain, site.Slug); err != nil {
			log.Printf("ștergere %s: %v", site.Domain, err)
		}
		return
	}
	_ = os.RemoveAll(m.OLS.SiteRoot(site.Domain))
}

// SetWildcard turns *.<domain> on or off for a site. Turning it on needs the
// site in Cloudflare; the wildcard DNS record is published and, when the
// site already has HTTPS, the certificate is reissued to cover it.
// Suspend stops a site (only the "suspended temporarily" page is served,
// an app container is stopped) or starts it again.
func (m *Manager) Suspend(ctx context.Context, id int64, on bool) error {
	if !on {
		if err := m.mayStart(id); err != nil {
			return err
		}
		// Everything starts, also what was stopped one by one.
		if err := m.Store.SetHostsStopped(id, nil); err != nil {
			return err
		}
	}
	return m.suspend(ctx, id, on)
}

// mayStart refuses to start a site that a quarantine or a pause holds.
func (m *Manager) mayStart(id int64) error {
	if _, err := m.Store.ActiveQuarantine(id); err == nil {
		return errors.New("site-ul e în carantină pentru e-mailurile trimise: administratorul îl poate elibera din Carantină e-mail")
	}
	if b, err := m.Store.ActiveVulnBlock(id); err == nil && !b.Open() {
		return errors.New("site-ul e oprit din cauza unei vulnerabilități critice: rezolv-o, apoi confirmă din pagina Vulnerabilități")
	}
	return nil
}

func (m *Manager) suspend(ctx context.Context, id int64, on bool) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if err := m.Store.SetSiteSuspended(id, on); err != nil {
		return err
	}
	if on || !site.DomainOff {
		if err := m.runApp(ctx, site, !on); err != nil {
			return err
		}
	}
	m.followDomains(ctx, id)
	return m.Apply()
}

// runApp starts or stops the containers of a site; other kinds follow the
// configuration that Apply writes.
func (m *Manager) runApp(ctx context.Context, site *store.Site, run bool) error {
	if IsCloud(site) && !CloudInstalled(site) {
		return nil
	}
	if site.BuildKind == "compose" {
		action := "start"
		if !run {
			action = "stop"
		} else if err := m.Services.Ensure(ctx, "apps", 90*time.Second); err != nil {
			return err
		}
		if err := m.composeAction(ctx, site, action); err != nil {
			log.Printf("%s: compose %s: %v", site.Domain, action, err)
		}
	} else if site.IsApp() && m.Apps != nil {
		name := containerName(site)
		if !run {
			if err := m.Apps.Stop(ctx, name); err != nil {
				log.Printf("%s: oprire container: %v", site.Domain, err)
			}
		} else if err := m.Services.Ensure(ctx, "apps", 90*time.Second); err != nil {
			return err
		} else if err := m.Apps.Start(ctx, name); err != nil {
			return fmt.Errorf("pornire container: %w", err)
		}
	}
	return nil
}

// SuspendHost stops or starts one domain of a site (0 = the site's own).
// Stopping the last one that runs stops the whole site; starting one of a
// stopped site leaves the others stopped.
func (m *Manager) SuspendHost(ctx context.Context, siteID, hostID int64, on bool) error {
	list, err := m.HostStates(siteID)
	if err != nil {
		return err
	}
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	off, found, running := map[int64]bool{}, false, false
	for _, h := range list {
		off[h.ID] = h.Stopped
		if h.ID == hostID {
			off[h.ID], found = on, true
		}
		running = running || !off[h.ID]
	}
	switch {
	case !found:
		return store.ErrNotFound
	case !running:
		return m.suspend(ctx, siteID, true)
	case site.Suspended:
		if on {
			return nil // it is stopped already
		}
		if err := m.mayStart(siteID); err != nil {
			return err
		}
	}
	if err := m.Store.SetHostsStopped(siteID, off); err != nil {
		return err
	}
	if site.Suspended {
		return m.suspend(ctx, siteID, false)
	}
	if hostID == 0 && site.DomainOff != on {
		if err := m.runApp(ctx, site, !on); err != nil {
			return err
		}
	}
	m.followDomains(ctx, siteID)
	return m.Apply()
}

// ServiceNeeds reports which optional services have sites using them.
func (m *Manager) ServiceNeeds() map[string]bool {
	need := map[string]bool{"mail": m.Store.MailDomainCount() > 0, "postgres": m.Store.PostgresCount() > 0,
		"dns": m.Store.LocalDNSCount() > 0}
	all, _ := m.Store.Sites()
	for _, s := range all {
		if s.IsApp() && (!IsCloud(&s) || CloudInstalled(&s)) {
			need["apps"] = true
		}
	}
	rows, _ := m.Store.DomainDockers(0)
	for _, d := range rows {
		if d.Mode != ModeWebsite {
			need["apps"] = true
		}
	}
	return need
}

// Restart starts a site's processes again: a fresh lsphp for PHP sites, the
// application for Python and Rust sites, a
// container restart for apps, a graceful OLS reload for the rest.
func (m *Manager) Restart(ctx context.Context, id int64) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if site.Suspended {
		return errors.New("site-ul e oprit: pornește-l mai întâi")
	}
	if !site.DomainOff {
		if err := m.restartApp(ctx, site); err != nil {
			return err
		}
	}
	if err := m.restartDomains(ctx, id, -1); err != nil {
		return err
	}
	if site.Kind == "php" || site.IsNative() {
		if err := m.Store.BumpSiteRestart(id); err != nil {
			return err
		}
	}
	return m.Apply()
}

func (m *Manager) restartApp(ctx context.Context, site *store.Site) error {
	if site.BuildKind == "compose" {
		return m.composeAction(ctx, site, "restart")
	}
	if IsCloud(site) && !CloudInstalled(site) {
		return nil
	}
	if site.IsApp() && m.Apps != nil {
		return m.Apps.Restart(ctx, containerName(site))
	}
	return nil
}

// RestartHost is Restart for one domain of a site (0 = the site's own).
func (m *Manager) RestartHost(ctx context.Context, siteID, hostID int64) error {
	list, err := m.HostStates(siteID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(h HostState) bool { return h.ID == hostID })
	if i < 0 {
		return store.ErrNotFound
	}
	if list[i].Stopped {
		return fmt.Errorf("%s e oprit: pornește-l mai întâi", list[i].Host)
	}
	if hostID == 0 {
		site, err := m.Store.Site(siteID)
		if err != nil {
			return err
		}
		if err := m.restartApp(ctx, site); err != nil {
			return err
		}
	}
	if err := m.restartDomains(ctx, siteID, hostID); err != nil {
		return err
	}
	if err := m.Store.BumpHostRestart(siteID, hostID); err != nil {
		return err
	}
	return m.Apply()
}

func (m *Manager) SetWildcard(ctx context.Context, id int64, on bool) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if on && (site.CFZone == "" || m.Store.Setting(SettingCFToken) == "") {
		return errors.New("subdomeniile wildcard cer DNS-ul site-ului în Cloudflare (Sincronizează DNS)")
	}
	if err := m.Store.SetSiteWildcard(id, on); err != nil {
		return err
	}
	site.Wildcard = on
	if site.CFZone != "" {
		if on {
			if err := m.SyncDNS(ctx, id, site.CFProxied); err != nil {
				return err
			}
		} else if c, err := m.dns(); err == nil {
			m.cfMu.Lock()
			err := c.DeleteOwned(ctx, site.CFZone, "*."+site.Domain)
			m.cfMu.Unlock()
			if err != nil {
				return err
			}
		}
	}
	cert, _ := m.OLS.CertPaths(site.Domain)
	if info, _ := ssl.Read(cert); on && site.SSL && !hasWildcard(info, site.Domain) {
		res, err := m.IssueSSL(ctx, id)
		if err == nil && !res.Wildcard {
			err = fmt.Errorf("*.%s e activ, dar certificatul acoperă doar domeniile create în panel: %w", site.Domain, res.Problem)
		}
		return err
	}
	if on {
		m.sslSoon(site.Domain)
	}
	return m.Apply()
}

// dbAdmin is the manager for a database's engine.
func (m *Manager) dbAdmin(d *store.Database) (dbm.Admin, error) {
	if d.IsPostgres() {
		if m.PG == nil {
			return nil, errors.New("PostgreSQL nu e instalat pe server")
		}
		return m.PG, nil
	}
	if m.DB == nil {
		return nil, errors.New("MariaDB nu e configurat")
	}
	return m.DB, nil
}

// CreateDatabase makes <slug>_<suffix> with a user of the same name and a
// generated password, which is returned once and never stored.
func (m *Manager) CreateDatabase(ctx context.Context, siteID int64, suffix string) (*store.Database, string, error) {
	return m.CreateDatabaseIn(ctx, siteID, suffix, "mariadb")
}

// CreateDatabaseIn is CreateDatabase for an engine: "mariadb" or "postgres".
func (m *Manager) CreateDatabaseIn(ctx context.Context, siteID int64, suffix, engine string) (*store.Database, string, error) {
	if engine != "mariadb" && engine != "postgres" {
		return nil, "", errors.New("motor de baze de date necunoscut")
	}
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, "", err
	}
	name, err := dbm.Names(site.Slug, suffix)
	if err != nil {
		return nil, "", err
	}
	pass := auth.RandomToken(18)
	d := &store.Database{SiteID: siteID, Name: name, User: name, Engine: engine}
	adm, err := m.dbAdmin(d)
	if err != nil {
		return nil, "", err
	}
	if engine == "postgres" && m.Services != nil {
		if err := m.Services.Ensure(ctx, "postgres", 60*time.Second); err != nil {
			return nil, "", err
		}
	}
	if err := m.Store.CreateDatabase(d); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, "", errors.New("există deja o bază cu acest nume")
		}
		return nil, "", err
	}
	if err := adm.Create(ctx, name, name, pass); err != nil {
		_ = m.Store.DeleteDatabase(d.ID)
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
	adm, err := m.dbAdmin(d)
	if err != nil {
		return err
	}
	if err := dropDatabase(ctx, adm, d); err != nil {
		return err
	}
	return m.Store.DeleteDatabase(dbID)
}

// EnsureLayout adds the directories newer versions expect (backup/,
// private_html/) to
// existing sites. Run at start-up.
func (m *Manager) EnsureLayout() {
	list, err := m.Store.Sites()
	if err != nil {
		return
	}
	for _, s := range list {
		root := m.OLS.SiteRoot(s.Domain)
		for _, d := range []string{"tmp", "backup"} {
			p := filepath.Join(root, d)
			if _, err := os.Stat(p); err == nil {
				continue
			}
			if err := os.Mkdir(p, 0o775); err == nil {
				_ = os.Chmod(p, 0o775|os.ModeSetgid)
			}
		}
		if err := m.preparePrivate(&s); err != nil {
			log.Printf("%s: private_html: %v", s.Domain, err)
		}
	}
}

// TmpMaxAge is how long files stay in a site's tmp/.
const TmpMaxAge = 72 * time.Hour

// CleanTmp removes old files from every site's tmp/, hourly.
func (m *Manager) CleanTmpLoop(ctx context.Context) {
	for {
		list, _ := m.Store.Sites()
		for _, s := range list {
			fm, err := files.Open(m.OLS.SiteRoot(s.Domain))
			if err != nil {
				continue
			}
			m.cleanEmptied(&s, fm)
			if n, err := fm.CleanTmp(TmpMaxAge, time.Now()); err != nil {
				log.Printf("%s: curățare tmp: %v", s.Domain, err)
			} else if n > 0 {
				log.Printf("%s: %d fișiere vechi șterse din tmp/", s.Domain, n)
			}
			fm.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}
