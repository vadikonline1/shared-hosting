// Command hpanel is the hosting panel. It runs as the unprivileged "hpanel"
// user; only install/install.sh runs as root.
//
//	hpanel serve              run the web panel
//	hpanel admin <user>       create or reset an admin: password on stdin, 2FA off
//	hpanel captcha-off        turn the login captcha off (if wrong keys lock you out)
//	hpanel unban [<ip>|all]   remove a ban; no ip: list bans
//	hpanel allow <ip|cidr>    put an address on the allow list (never blocked)
//	hpanel confirm-ip <user> <ip>  confirm an address for a user (when no mail arrives)
//	hpanel confirm-ip off|on  stop or start asking for confirmed addresses
//	hpanel firewall-seed <ip>...  allow SSH/SFTP from these IPs (installer, once)
//	hpanel apply              re-render the OLS config and request a reload
//	hpanel reload             request a graceful OLS reload (used by acme.sh)
//	hpanel cron-daemon -jobs <file>  run site cron jobs (as the sites user)
//	hpanel python-daemon      root, from hpanel-python.service only: keep the
//	                          Python and Rust sites running, each as its site's user
//	hpanel setup              installer only (root): the one-time page on port 8080
//	                          (panel address, e-mail, admin password)
//	hpanel admin-hash <user>  installer only: like admin, with a bcrypt hash
//	hpanel php-in-use         list the PHP versions chosen by sites
//	hpanel ols-prepare <httpd_config.conf> <sites user> <include path>
//	                          installer only (root): prepare OLS's main config
//	hpanel firewall-apply     root, from hpanel-firewall units only: load the
//	                          nftables table (base + rules written by the panel)
//	hpanel shield-daemon      root, from hpanel-shield.service only: keep the
//	                          nftables table of blocked addresses up to date
//	hpanel os-update          root, from hpanel-os-update.service only: security
//	                          updates of the operating system
//	hpanel uninstall-apply    root, from hpanel-uninstall-request.service only: mail
//	                          the code for removing the panel, check it, start the removal
//	hpanel uninstall-code|uninstall-check|uninstall-list  root, from
//	                          install/uninstall.sh only: the same code from the
//	                          command line, and what the panel created
//	hpanel cert-scan          root, from hpanel-cert-scan.service only: find the
//	                          certificates in the sites' files
//	hpanel service-apply      root, from hpanel-services.service only: run the
//	                          start/stop/restart requests of the panel (fixed allowlist)
package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/vadikonline1/shared-hosting/internal/cms"
	"github.com/vadikonline1/shared-hosting/internal/gitsync"
	"github.com/vadikonline1/shared-hosting/internal/services"
	"github.com/vadikonline1/shared-hosting/internal/siteusers"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/av"
	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/certscan"
	"github.com/vadikonline1/shared-hosting/internal/config"
	"github.com/vadikonline1/shared-hosting/internal/cron"
	"github.com/vadikonline1/shared-hosting/internal/dbm"
	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/firewall"
	"github.com/vadikonline1/shared-hosting/internal/guard"
	"github.com/vadikonline1/shared-hosting/internal/health"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/malware"
	"github.com/vadikonline1/shared-hosting/internal/monitor"
	"github.com/vadikonline1/shared-hosting/internal/notify"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/osupdate"
	"github.com/vadikonline1/shared-hosting/internal/outmail"
	"github.com/vadikonline1/shared-hosting/internal/pyapp"
	"github.com/vadikonline1/shared-hosting/internal/setup"
	"github.com/vadikonline1/shared-hosting/internal/sftpd"
	"github.com/vadikonline1/shared-hosting/internal/shield"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
	"github.com/vadikonline1/shared-hosting/internal/term"
	"github.com/vadikonline1/shared-hosting/internal/uninstall"
	"github.com/vadikonline1/shared-hosting/internal/vulnscan"
	"github.com/vadikonline1/shared-hosting/internal/waf"
	"github.com/vadikonline1/shared-hosting/internal/web"
	"golang.org/x/crypto/bcrypt"
)

func main() {
	cfgPath := flag.String("config", "/etc/hpanel/config.json", "config file")
	flag.Parse()
	if flag.Arg(0) == "ols-prepare" {
		// The one subcommand meant for root: a pure text transform of
		// httpd_config.conf, run by the installer. It reads no panel state.
		olsPrepare(flag.Arg(1), flag.Arg(2), flag.Arg(3))
		return
	}
	if flag.Arg(0) == "setup" {
		// Root, from the installer only, before anything is configured.
		setupPage(flag.Args()[1:])
		return
	}
	if flag.Arg(0) == "firewall-apply" {
		// Root, from hpanel-firewall(.apply).service only: builds the
		// nftables table from root's base file and the panel's rules file,
		// validating every field again. It reads no other panel state.
		firewallApply(flag.Args()[1:])
		return
	}
	if flag.Arg(0) == "shield-daemon" {
		// Root, from hpanel-shield.service only: loads the addresses the
		// panel blocks into nftables; the file is data, checked again.
		shieldDaemon()
		return
	}
	if flag.Arg(0) == "service-apply" {
		// Root, from hpanel-services.service only: the requests are data,
		// checked against the fixed allowlist of internal/services.
		if os.Geteuid() != 0 {
			log.Fatal("service-apply rulează doar ca root (hpanel-services.service)")
		}
		if err := services.Apply("/var/lib/hpanel/run/services", filepath.Join(stateDir, "services.json"), "systemctl"); err != nil {
			log.Fatal(err)
		}
		return
	}
	if flag.Arg(0) == "malware-apply" || flag.Arg(0) == "malware-scan" {
		// Root, from hpanel-malware.service (the panel's requests, checked
		// again) and hpanel-malware-scan.timer: runs Linux Malware Detect.
		malwareRoot(flag.Arg(0))
		return
	}
	if flag.Arg(0) == "cert-scan" {
		// Root, from hpanel-cert-scan.service only: lists the certificates
		// in the server's files for the panel.
		if os.Geteuid() != 0 {
			log.Fatal("cert-scan rulează doar ca root (hpanel-cert-scan.service)")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		rep := certscan.Default().Scan(ctx)
		must(rep.Write(filepath.Join(stateDir, "certs.json")))
		log.Printf("%d certificate găsite", len(rep.Certs))
		return
	}
	if flag.Arg(0) == "os-update" {
		// Root, from hpanel-os-update.service only: runs apt or dnf when
		// the nightly run is due or the panel asked for it.
		osUpdate()
		return
	}
	if strings.HasPrefix(flag.Arg(0), "uninstall-") {
		// Root, from hpanel-uninstall-request.service or install/uninstall.sh:
		// the panel's requests are data, the code is root's (internal/uninstall).
		uninstallRoot(*cfgPath, flag.Arg(0), flag.Args()[1:])
		return
	}
	if flag.Arg(0) == "dns-apply" {
		// Root, from hpanel-dns-apply.service only: copies the zones the
		// panel wrote into BIND's directory after named-checkzone.
		dnsApply()
		return
	}
	if flag.Arg(0) == "mail-names" {
		// Root, from hpanel-mail-reload.service only: tells Dovecot which
		// certificate goes with each mail.<domain>.
		cfg, err := config.Load(*cfgPath)
		must(err)
		if cfg.Mail.Dir != "" {
			must(mail.ApplyDovecotNames(cfg.Mail.Dir))
		}
		return
	}
	if flag.Arg(0) == "siteusers-apply" {
		// Root, from hpanel-siteusers.service only: creates or deletes the
		// Linux user hp_<slug> and /home/<domain> of one site per request.
		siteUsersApply()
		return
	}
	if flag.Arg(0) == "term-daemon" {
		// Root, from hpanel-term.service: web terminal sessions, each as
		// its site's user, shut in the site's directory.
		termDaemon(flag.Args()[1:])
		return
	}
	if flag.Arg(0) == "term-child" {
		// Started only by term-daemon, in new namespaces (PID 1 there).
		if err := term.ChildMain("/home", flag.Arg(1), flag.Arg(2), flag.Arg(3)); err != nil {
			fmt.Fprintln(os.Stderr, "terminal:", err)
			os.Exit(1)
		}
		return
	}
	if flag.Arg(0) == "python-daemon" {
		// Root, from hpanel-python.service: starts each Python and Rust site as its
		// own user (py-exec); the list of sites is data, checked again.
		pythonDaemon()
		return
	}
	if flag.Arg(0) == "py-exec" {
		// One Python site, started by python-daemon with the site user's
		// identity; refuses root.
		if err := pyapp.ExecMain(); err != nil {
			os.Exit(1)
		}
		return
	}
	if flag.Arg(0) == "cron-daemon" {
		// Runs as hpsites (shared sites user), or as root with per-site
		// users, where every job runs as its site's user (cron-exec). It
		// must not need the panel config.
		cronDaemon(flag.Args()[1:])
		return
	}
	if flag.Arg(0) == "cron-exec" {
		// One job, started by the root cron daemon with the site user's
		// identity; refuses root.
		if err := cron.ExecMain(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Geteuid() == 0 {
		log.Fatal("hpanel nu rulează ca root; folosește utilizatorul hpanel")
	}
	// Files the panel creates stay writable for the sites group (PHP).
	syscall.Umask(0o002)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	r := renderer(cfg)

	switch cmd := flag.Arg(0); cmd {
	case "reload":
		// Run by acme.sh after a renewal: OLS, and the mail certificate
		// when it is the panel hostname's.
		must(r.Reload())
		if cfg.Mail.Dir != "" {
			md := mailDir(cfg)
			cert, key := r.DefaultCert, r.DefaultKey
			if r.PanelHasCert() {
				cert, key = r.CertPaths(r.PanelHost)
			}
			if err := md.SyncTLS(cert, key); err != nil {
				log.Printf("certificat e-mail: %v", err)
			}
		}
	case "apply":
		m, closeFn := manager(cfg, *cfgPath, r)
		defer closeFn()
		must(m.Apply())
	case "admin":
		adminCmd(cfg, flag.Arg(1), false)
	case "admin-hash":
		adminCmd(cfg, flag.Arg(1), true)
	case "php-in-use":
		phpInUse(cfg)
	case "firewall-seed":
		firewallSeed(cfg, *cfgPath, flag.Args()[1:])
	case "unban":
		unbanCmd(cfg, flag.Arg(1))
	case "allow":
		allowCmd(cfg, flag.Arg(1))
	case "confirm-ip":
		confirmIPCmd(cfg, *cfgPath, flag.Arg(1), flag.Arg(2))
	case "captcha-off":
		// Recovery when wrong captcha keys block the login page.
		st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
		must(err)
		must(st.SetSetting("captcha_provider", "off"))
		st.Close()
		fmt.Println("captcha oprit (repornește din Setări)")
	case "serve", "":
		serve(cfg, *cfgPath, r)
	default:
		log.Fatalf("comandă necunoscută: %s", cmd)
	}
}

func olsPrepare(path, user, include string) {
	if path == "" || user == "" || include == "" {
		log.Fatal("folosire: hpanel ols-prepare <httpd_config.conf> <utilizator site-uri> <cale include>")
	}
	must(prepareOLS(path, user, include))
	// Without it the web filter stays off; the rest works.
	if err := waf.InstallBody(filepath.Join(filepath.Dir(filepath.Dir(path)), "modules")); err != nil {
		log.Printf("filtrul web: %v", err)
	}
}

func prepareOLS(path, user, include string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	out := ols.PrepareServerConfig(string(b), user, include)
	tmp := path + ".hpanel-tmp"
	if err := os.WriteFile(tmp, []byte(out), fi.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func cronDaemon(args []string) {
	fs := flag.NewFlagSet("cron-daemon", flag.ExitOnError)
	jobs := fs.String("jobs", "/srv/hpanel/cron/jobs.json", "jobs file written by the panel")
	root := fs.String("root", "/home", "site directories (root daemon with per-site users)")
	_ = fs.Parse(args)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("cron: citesc %s", *jobs)
	if os.Geteuid() == 0 {
		self, err := os.Executable()
		must(err)
		cron.DaemonWith(ctx, *jobs, cron.Options{Root: *root, Exec: cron.ExecAs(self)})
		return
	}
	cron.Daemon(ctx, *jobs)
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func renderer(cfg *config.Config) *ols.Renderer {
	return &ols.Renderer{
		ConfDir: cfg.OLS.ConfDir, SitesRoot: cfg.SitesRoot, ChallengeDir: cfg.OLS.ChallengeDir,
		SSLDir: cfg.OLS.SSLDir, PanelHost: cfg.Hostname, PanelUpstream: cfg.OLS.PanelUpstream,
		PHPBinary: cfg.PHP.Binary, DefaultCert: cfg.OLS.DefaultCert, DefaultKey: cfg.OLS.DefaultKey,
		ReloadTrigger: cfg.OLS.ReloadTrigger,
		WebmailRoot:   cfg.Webmail.Root, WebmailData: cfg.Webmail.Data, WebmailUser: cfg.Webmail.User,
		PMARoot: cfg.PHPMyAdmin.Root, PMAData: cfg.PHPMyAdmin.Data, PMAUser: cfg.PHPMyAdmin.User, PMAListen: cfg.PHPMyAdmin.Listen,
		SuspendedDir: suspendedDir(cfg),
		ShieldLog:    cfg.Shield.WebLog,
		WAFModule:    wafModule(cfg.PHP.Binary), WAFLog: filepath.Join(cfg.DataDir, "waf.log"),
	}
}

// wafModule is OpenLiteSpeed's ModSecurity module, from its own package.
func wafModule(php string) string {
	d := lswsDir(php)
	if d == "" {
		return ""
	}
	return filepath.Join(d, "modules", "mod_security.so")
}

func manager(cfg *config.Config, cfgPath string, r *ols.Renderer) (*sites.Manager, func()) {
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	db, err := dbm.Open(cfg.DB.DSN, cfg.DB.UserHost)
	must(err)
	self, err := os.Executable()
	must(err)
	r.Shield = func() ols.ShieldRules { return ols.ShieldRules(shield.Web(st, shieldPaths(cfg))) }
	m := &sites.Manager{
		Store: st, OLS: r, DB: db, PHPVersion: cfg.PHP.Version, LSWSDir: lswsDir(cfg.PHP.Binary),
		SSL: &ssl.AcmeSh{
			Home: cfg.ACME.Home, Email: cfg.ACME.Email, ChallengeDir: cfg.OLS.ChallengeDir,
			ReloadCmd: self + " -config " + cfgPath + " reload",
		},
		AppsNetwork: cfg.Apps.NetworkMode, PortMin: cfg.Apps.PortMin, PortMax: cfg.Apps.PortMax,
		DefaultIP: cfg.PublicIP, HostSites: cfg.Apps.HostSitesRoot,
	}
	r.Logs = m.LogPolicy
	m.PHPIniDir = cfg.PHP.IniDir
	if dirExists(cfg.OLS.PageCacheDir) {
		m.PageCacheDir = cfg.OLS.PageCacheDir
	}
	m.CronFile, m.CronPathExt = cfg.Cron.JobsFile, cfg.Cron.PathExtra
	if cfg.Mail.Dir != "" {
		m.Mail, m.MailHost = mailDir(cfg), cfg.Hostname
		m.OutQueue = &outmail.Queue{Bin: eximBin()}
		m.EximLog, m.AdminMail = cfg.Shield.EximLog, cfg.SMTP.To
	}
	personal := personalChannels(cfg, st)
	hub := &notify.Hub{
		Personal: personal,
		Mailer:   &notify.Mailer{Addr: cfg.SMTP.Addr, From: cfg.SMTP.From, To: cfg.SMTP.To, KeyFile: panelKey(cfg)},
		Telegram: func() *notify.Telegram { return web.TelegramFrom(st) },
		Host:     cfg.Hostname,
	}
	m.Notify = hub.Notify
	m.PanelURL = "https://" + cfg.Hostname
	m.NotifyUser = func(u store.User, subject, body string) { personal.ToUser(u, subject, body) }
	m.ACMEEmail = cfg.ACME.Email
	m.WordPress = &cms.WordPress{URL: cfg.CMS.WordPressURL, CacheDir: filepath.Join(cfg.DataDir, "cms-cache")}
	if u := os.Getenv("HPANEL_WORDPRESS_URL"); u != "" {
		m.WordPress.URL = u
	}
	m.PHPDBHost = cms.DBHost(cfg.DB.DSN)
	m.SiteDB = func(name, user, password string) (*sql.DB, error) {
		return dbm.OpenAs(cfg.DB.DSN, name, user, password)
	}
	if cfg.Antivirus.Clamd != "" {
		m.AV = &av.Scanner{Addr: cfg.Antivirus.Clamd}
	}
	m.Malware = malwareClient(cfg.DataDir)
	if restic, err := exec.LookPath("restic"); err == nil {
		m.Backups = &sites.Backups{
			Runner: &backup.Runner{Bin: restic, CacheDir: filepath.Join(cfg.DataDir, "restic-cache")},
			Dumper: &dbm.Dumper{DSN: cfg.DB.DSN, Tool: db},
			TmpDir: filepath.Join(cfg.DataDir, "backup-tmp"),
			Notify: hub.Notify,
		}
	}
	if cfg.SiteUsers {
		m.SiteUsers = &siteusers.Client{
			Spool: filepath.Join(cfg.DataDir, "run", "siteusers"), Result: filepath.Join(stateDir, "siteusers.json"),
			Root: cfg.SitesRoot,
		}
		m.WPCLI = &cms.WPCLI{URL: cms.WPCLIURL, Dir: filepath.Join(cfg.DataDir, "cms-cache")}
		m.Composer = &laravel.Composer{URL: laravel.ComposerURL, Dir: filepath.Join(cfg.DataDir, "composer")}
		m.RunSite = func(ctx context.Context, s *store.Site, script string, out io.Writer) error {
			return term.Run(ctx, term.Socket, term.Request{Domain: s.Domain, Slug: s.Slug, Script: script}, out)
		}
		m.RunSiteOff = func() string {
			if _, err := os.Stat(term.Socket); err != nil {
				return "Serviciul de terminal (hpanel-term), prin care rulează comenzile site-ului, nu e pornit."
			}
			return ""
		}
	}
	if (cfg.Python.Enabled || cfg.Rust.Enabled) && cfg.SiteUsers {
		m.Python = &sites.Python{
			File: filepath.Join(cfg.DataDir, "run", "pyapps.json"), Status: filepath.Join(stateDir, "pyapps.json"),
			LogDir: pythonLogs,
		}
		if cfg.Python.Enabled {
			m.Python.Versions = pyapp.Versions
		}
		if cfg.Rust.Enabled {
			m.Python.Rust = pyapp.RustVersion
		}
	}
	if cfg.DNS.Dir != "" {
		m.LocalDNS = &dnszone.Writer{Dir: cfg.DNS.Dir, Trigger: filepath.Join(cfg.DataDir, "run", "dns-reload")}
	}
	if cfg.Postgres.DSN != "" {
		if pg, err := dbm.OpenPostgres(cfg.Postgres.DSN); err == nil {
			m.PG = pg
			if m.Backups != nil {
				m.Backups.PGDumper = &dbm.PGDumper{DSN: cfg.Postgres.DSN, Tool: pg}
			}
		} else {
			log.Printf("postgres: %v", err)
		}
	}
	if cfg.Apps.DockerSocket != "" {
		m.Apps = docker.New(cfg.Apps.DockerSocket)
		m.AppsUser = "hpapps"
		if dockerBin, err := exec.LookPath("docker"); err == nil {
			if exec.Command(dockerBin, "compose", "version").Run() == nil {
				m.Compose = &docker.Compose{Bin: dockerBin, Host: "unix://" + cfg.Apps.DockerSocket}
			}
		}
		if cfg.Apps.NetworkMode != "" {
			m.AppsUser = "" // local dev stack: rootful Docker, no ACLs needed
		}
	}
	return m, func() { st.Close() }
}

// eximBin finds Exim ("exim" on both families; Debian also has exim4).
func eximBin() string {
	for _, n := range []string{"exim", "exim4"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	for _, p := range []string{"/usr/sbin/exim", "/usr/sbin/exim4"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func mailDir(cfg *config.Config) *mail.Dir {
	return &mail.Dir{Path: cfg.Mail.Dir, VmailDir: cfg.Mail.VmailDir, ReloadTrigger: cfg.Mail.ReloadTrigger, Selector: cfg.Mail.DKIMSelector, Host: strings.ToLower(cfg.Hostname)}
}

// setupPage serves the installer's page until it is filled in; the installer
// opens and closes the port in the firewall around it.
func setupPage(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "address of the page")
	out := fs.String("out", "", "file for the answers")
	ips := fs.String("ips", "", "addresses of this server, separated by commas")
	host := fs.String("hostname", "", "suggested panel address")
	email := fs.String("email", "", "suggested e-mail")
	wait := fs.Duration("wait", 2*time.Hour, "give up after")
	_ = fs.Parse(args)
	if *out == "" {
		log.Fatal("folosire: hpanel setup -out <fișier> [-listen :8080] [-ips ...]")
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("pagina de configurare nu poate porni: %v", err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	var addrs []net.IP
	for _, s := range strings.Split(*ips, ",") {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			addrs = append(addrs, ip)
		}
	}
	cert, fingerprint, err := setup.Certificate(addrs)
	must(err)
	page := &web.SetupPage{Code: setup.NewCode(), Host: *host, Email: *email, WrongDelay: time.Second,
		Done: make(chan struct{}), Save: func(a setup.Answers) error { return a.Write(*out) }}
	h, err := page.Handler()
	must(err)
	fmt.Print("\n============================================================\n Deschide în browser și completează adresa panelului, e-mailul și parola:\n\n")
	for _, ip := range addrs {
		fmt.Printf("   https://%s/?cod=%s\n", net.JoinHostPort(ip.String(), port), page.Code)
	}
	fmt.Printf("\n Cod de instalare: %s\n Browserul te avertizează că certificatul e self-signed: continuă.\n Amprenta lui (SHA-256): %s\n\n Aștept... (portul %s se închide după ce trimiți formularul)\n============================================================\n",
		page.Code, fingerprint, port)
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := setup.Serve(ctx, l, cert, h, page.Done, 5*time.Second); err != nil {
		log.Fatalf("configurarea nu a fost făcută: %v", err)
	}
}

// phpInUse prints the versions that sites chose, one per line.
func phpInUse(cfg *config.Config) {
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	all, err := st.Sites()
	must(err)
	seen := map[string]bool{}
	for _, s := range all {
		if s.PHPVersion != "" && !seen[s.PHPVersion] {
			seen[s.PHPVersion] = true
			fmt.Println(s.PHPVersion)
		}
	}
}

func adminCmd(cfg *config.Config, user string, hashed bool) {
	if user == "" {
		log.Fatal("folosire: hpanel admin <utilizator>  (parola se citește de pe stdin)")
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	pw, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && pw == "" {
		log.Fatal("lipsește parola pe stdin")
	}
	hash := strings.TrimRight(pw, "\r\n")
	if hashed {
		_, err = bcrypt.Cost([]byte(hash))
	} else {
		hash, err = auth.HashPassword(hash)
	}
	must(err)
	must(st.CreateAdmin(user, hash))
	fmt.Printf("admin %q salvat\n", user)
}

func serve(cfg *config.Config, cfgPath string, r *ols.Renderer) {
	m, closeFn := manager(cfg, cfgPath, r)
	defer closeFn()
	// Existing sites get their own users (and move to /home/<domain>)
	// before OLS is told to run their PHP as those users.
	redeploy := m.EnsureSiteUsers()
	// Make sure the OLS config and cron file match the store on every start.
	if err := m.Apply(); err != nil {
		log.Printf("apply la pornire: %v", err)
	}
	if len(redeploy) > 0 {
		go func() {
			for _, id := range redeploy {
				dctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				if err := m.Deploy(dctx, id); err != nil {
					log.Printf("redeploy după mutare (site %d): %v", id, err)
				}
				cancel()
			}
		}()
	}
	if err := m.WriteCron(); err != nil {
		log.Printf("cron la pornire: %v", err)
	}
	if err := m.WriteMail(); err != nil {
		log.Printf("e-mail la pornire: %v", err)
	}
	if err := m.SyncMailTLS(); err != nil {
		log.Printf("certificat e-mail la pornire: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := m.WriteOutmail(); err != nil {
		log.Printf("limite e-mail la pornire: %v", err)
	}
	// Sites over their mail limits or sending spam go into quarantine.
	go m.QuarantineLoop(ctx, 30*time.Second)
	// Journal of the mail sent from here, and who sends spam.
	go m.MailLogLoop(ctx)
	// Malware found by Linux Malware Detect: recorded and notified.
	go m.MalwareLoop(ctx, time.Minute)
	if m.Backups != nil {
		go m.BackupScheduler(ctx)
	}
	m.GitWork = filepath.Join(cfg.DataDir, "git")
	_ = os.MkdirAll(m.GitWork, 0o700)
	m.DockerInterrupted()
	if gitBin, err := exec.LookPath("git"); err == nil {
		m.Git = &gitsync.Git{Bin: gitBin, Home: filepath.Join(cfg.DataDir, "git-home")}
		_ = os.MkdirAll(m.Git.Home, 0o700)
		go m.GitLoop(ctx)
	}
	m.EnsureLayout()
	go m.CleanTmpLoop(ctx)
	go m.LogsLoop(ctx)
	go m.PageCacheLoop(ctx)
	go m.SecretsLoop(ctx, 10*time.Minute)
	go m.SSLLoop(ctx, time.Hour)
	go m.CFSyncLoop(ctx)
	m.Health = &health.Prober{PublicIP: m.PublicIP, CFRanges: func() []netip.Prefix { return shield.Cloudflare(shieldPaths(cfg)) }}
	go m.HealthLoop(ctx)
	go m.CloudLoop(ctx)
	m.CertReport, m.CertRequest = filepath.Join(stateDir, "certs.json"), filepath.Join(cfg.DataDir, "run", "cert-scan-request")
	go m.CertLoop(ctx)
	src := vulnscan.DefaultSources()
	m.VulnSources = &src
	go m.VulnLoop(ctx)
	if spool := filepath.Join(cfg.DataDir, "run", "services"); dirExists(spool) {
		m.Services = &services.Controller{
			Spool: spool, ResultPath: filepath.Join(stateDir, "services.json"),
			Auto:   func() bool { return m.Store.Setting(web.SettingServicesAuto) != "off" },
			Needed: m.ServiceNeeds,
			Log:    func(msg string) { m.Store.AddAudit("sistem", "", "servicii: "+msg) },
		}
		if m.OutQueue != nil {
			m.OutQueue.Ask = m.Services.MailQueue
		}
		go m.Services.Loop(ctx, 5*time.Minute)
	}
	mon := &monitor.Monitor{
		Read: sysinfo.Reader{}.Read,
		Services: func(ctx context.Context) map[string]string {
			return services.DropUnneeded(monitor.SystemdStates(ctx, monitor.DefaultServices), m.ServiceNeeds())
		},
		Update:   func() map[string]string { return firewall.ReadStatus(filepath.Join(stateDir, "update-status")) },
		Notify:   m.Notify,
		Seen:     func() string { return m.Store.Setting("notify_update_seen") },
		MarkSeen: func(v string) { _ = m.Store.SetSetting("notify_update_seen", v) },
		System: func() (string, string, string) {
			st, _ := osPaths(cfg).ReadState()
			return st.Notice()
		},
		SystemSeen:  func() string { return m.Store.Setting("notify_os_seen") },
		SystemMark:  func(v string) { _ = m.Store.SetSetting("notify_os_seen", v) },
		SummaryHour: 9,
		DailyOn:     func() bool { return m.Store.Setting(web.SettingNotifyDaily) != "off" },
		Sites:       m.DailyReport,
		DailySeen:   func() string { return m.Store.Setting("notify_daily_seen") },
		DailyMark:   func(v string) { _ = m.Store.SetSetting("notify_daily_seen", v) },
	}
	go func() {
		// Give services a moment after a boot or an update.
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
		mon.Run(ctx)
	}()
	fwRules := filepath.Join(cfg.DataDir, "run", "firewall-rules.json")
	if _, err := os.Stat(filepath.Join(filepath.Dir(cfgPath), "firewall.json")); err != nil {
		fwRules = ""
	}
	// Attack protection: needs the managed firewall to block anything.
	var sh *shield.Engine
	if fwRules != "" {
		sh = &shield.Engine{
			Store: m.Store, Paths: shieldPaths(cfg), WebLog: cfg.Shield.WebLog, EximLog: cfg.Shield.EximLog,
			Journal: true, Notify: m.Notify, ApplyWeb: m.Apply, PanelURL: m.PanelURL,
			Clouds:     m.CloudSites,
			NotifySite: func(id int64, subject, body string) { m.TellOwners(id, subject, body, "/attacks") },
		}
		go sh.Run(ctx)
	}
	go m.WAFLoop(ctx, func(h waf.Hit) {
		if sh != nil {
			sh.WAFHit(h)
		}
	})
	gd := &guard.Guard{
		Store: m.Store,
		Exempt: func(ip netip.Addr) bool {
			return web.FirewallAllows(m.Store, ip) || sh != nil && sh.Allowed(ip)
		},
		OnBan: func(ip, reason string) { go m.Notify("🚫 IP blocat permanent: "+ip, reason) },
	}
	if sh != nil {
		gd.Escalate = func(ip, reason string) (time.Time, bool) {
			a, err := netip.ParseAddr(ip)
			if err != nil {
				return time.Time{}, false
			}
			return sh.Report(a, "login", reason)
		}
	}
	if cfg.SFTP.Listen != "" {
		ln, err := net.Listen("tcp", cfg.SFTP.Listen)
		must(err)
		sd := &sftpd.Server{Store: m.Store, SitesRoot: cfg.SitesRoot, HostKeyPath: filepath.Join(cfg.DataDir, "sftp_host_ed25519"), Guard: gd,
			AV: m.AV, Notify: m.Notify, Secret: m.SweepDomain}
		go func() {
			log.Printf("SFTP ascultă pe %s", cfg.SFTP.Listen)
			if err := sd.Serve(ctx, ln); err != nil {
				log.Printf("sftp: %v", err)
			}
		}()
	}
	au := auth.New(m.Store)
	au.Guard = gd
	srv := &web.Server{
		Auth: au, Sites: m, Store: m.Store, Mailer: &notify.Mailer{Addr: cfg.SMTP.Addr, From: cfg.SMTP.From, KeyFile: panelKey(cfg)},
		PanelHost: cfg.Hostname, PHP: cfg.PHP.Version, Secure: true, SFTPListen: cfg.SFTP.Listen,
		UpdateStatus:    filepath.Join(stateDir, "update-status"),
		OS:              osPaths(cfg),
		Uninstall:       uninstall.NewPaths(cfg.DataDir, stateDir),
		UpdateTrigger:   filepath.Join(cfg.DataDir, "run", "update-trigger"),
		FirewallBase:    filepath.Join(filepath.Dir(cfgPath), "firewall.json"),
		FirewallRules:   filepath.Join(cfg.DataDir, "run", "firewall-rules.json"),
		FirewallTrigger: filepath.Join(cfg.DataDir, "run", "firewall-apply"),
		FirewallStatus:  filepath.Join(stateDir, "firewall-status"),
		Shield:          sh,
		AdminEmail:      cfg.SMTP.To,
		Channels:        personalChannels(cfg, m.Store),
		UploadDir:       filepath.Join(cfg.DataDir, "uploads"),
	}
	if r.PMAOn() || cfg.PGAdmin.Socket != "" && m.PG != nil {
		srv.DBAdmin = &web.DBAdmin{PMASecret: cfg.PHPMyAdmin.Secret}
		if r.PMAOn() {
			srv.DBAdmin.PMAAddr = r.PMAListen
		}
		if m.PG != nil {
			srv.DBAdmin.PGSocket, srv.DBAdmin.FullSockets = cfg.PGAdmin.Socket, cfg.PGAdmin.FullSockets
		}
	}
	go srv.ExpireLoop(ctx)
	if _, err := os.Stat(srv.FirewallBase); err != nil {
		srv.FirewallRules = "" // no managed firewall (--firewall none or dev)
	} else if err := web.SyncFirewallRules(m.Store, srv.FirewallBase, srv.FirewallRules); err != nil {
		log.Printf("firewall la pornire: %v", err)
	}
	if m.SiteUsers != nil {
		srv.TermSocket = term.Socket
	}
	if m.LocalDNS != nil {
		srv.DNSStatus = filepath.Join(stateDir, "dns.json")
		m.OnDNSPorts = func() {
			if err := web.SyncFirewall(m.Store, srv.FirewallBase, srv.FirewallRules, srv.FirewallTrigger); err != nil {
				log.Printf("firewall după DNS: %v", err)
			}
		}
		if err := m.SyncLocalDNS(); err != nil {
			log.Printf("DNS local: %v", err)
		}
	}
	h, err := srv.Handler()
	must(err)
	hs := &http.Server{
		Addr: cfg.Listen, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
	}
	go func() {
		log.Printf("hpanel ascultă pe %s (panel: https://%s)", cfg.Listen, cfg.Hostname)
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
}

// stateDir holds root-written status files the panel only reads
// (root:hpanel 0750), so root never writes into a directory hpanel owns.
const stateDir = "/var/lib/hpanel-state"

func firewallApply(args []string) {
	fs := flag.NewFlagSet("firewall-apply", flag.ExitOnError)
	basePath := fs.String("base", "/etc/hpanel/firewall.json", "base (root)")
	rulesPath := fs.String("rules", "/var/lib/hpanel/run/firewall-rules.json", "rules written by the panel")
	nftPath := fs.String("out", "/etc/hpanel/hpanel.nft", "generated ruleset")
	statusPath := fs.String("status", filepath.Join(stateDir, "firewall-status"), "status for the panel")
	fs.Parse(args)
	if os.Geteuid() != 0 {
		log.Fatal("firewall-apply rulează doar ca root (hpanel-firewall.service)")
	}
	base, err := firewall.LoadBase(*basePath)
	if err != nil {
		log.Fatal(err)
	}
	rules, rerr := firewall.LoadRules(*rulesPath)
	if rerr != nil {
		// Bad rules file: keep the machine reachable with the public ports
		// and the previous ruleset untouched.
		log.Printf("reguli ignorate: %v", rerr)
		_ = firewall.WriteStatus(*statusPath, groupID("hpanel"), rerr)
		os.Exit(1)
	}
	err = firewall.Apply(base, rules, *nftPath)
	if serr := firewall.WriteStatus(*statusPath, groupID("hpanel"), err); serr != nil {
		log.Printf("status: %v", serr)
	}
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("firewall aplicat: %d reguli", len(rules))
}

// dnsApply loads the panel's zones into BIND (root). BIND's directory and
// group depend on the distribution: /etc/bind (Debian, AppArmor allows it)
// or /var/named (RHEL, SELinux type named_zone_t).
func dnsApply() {
	if os.Geteuid() != 0 {
		log.Fatal("dns-apply rulează doar ca root (hpanel-dns-apply.service)")
	}
	dst, group := "/var/named/hpanel", "named"
	if dirExists("/etc/bind") {
		dst, group = "/etc/bind/hpanel", "bind"
	}
	ck, conf, reload := dnszone.Commands()
	a := &dnszone.Applier{
		Src: "/var/lib/hpanel/dns", Dst: dst, Gid: groupID(group),
		Status: filepath.Join(stateDir, "dns.json"), StatusGid: groupID("hpanel"),
		CheckZone: ck, CheckConf: conf, Reload: reload,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := a.Apply(ctx); err != nil {
		log.Fatal(err)
	}
}

// panelKey is the login of the panel for the local Exim ("" = none).
func panelKey(cfg *config.Config) string {
	if cfg.Mail.Dir == "" {
		return ""
	}
	return mail.PanelKeyFile(cfg.Mail.Dir)
}

// personalChannels sends on the channels users connected in "Contul meu".
func personalChannels(cfg *config.Config, st *store.Store) *notify.Personal {
	return &notify.Personal{Store: st, Mailer: &notify.Mailer{Addr: cfg.SMTP.Addr, From: cfg.SMTP.From, KeyFile: panelKey(cfg)}, Host: cfg.Hostname, ServerMail: cfg.SMTP.To}
}

func shieldPaths(cfg *config.Config) shield.Paths { return shield.NewPaths(cfg.DataDir, stateDir) }

func osPaths(cfg *config.Config) osupdate.Paths { return osupdate.NewPaths(cfg.DataDir, stateDir) }

// osUpdate is the root half of the system updates.
func osUpdate() {
	if os.Geteuid() != 0 {
		log.Fatal("os-update rulează doar ca root (hpanel-os-update.service)")
	}
	const logPath = "/var/log/hpanel-os-update.log"
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > 5<<20 {
		_ = os.Rename(logPath, logPath+".1")
	}
	out, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	must(err)
	defer out.Close()
	_, err = exec.LookPath("apt-get")
	a := &osupdate.Applier{
		Paths: osupdate.NewPaths("/var/lib/hpanel", stateDir), Gid: groupID("hpanel"), Debian: err == nil,
		Watch:    append([]string{"hpanel", "ssh", "sshd"}, monitor.DefaultServices...),
		LockPath: "/run/hpanel-update.lock", Log: out, Settle: 5 * time.Second,
		Cache: "/var/cache/hpanel",
		PrepareWeb: func() error {
			return prepareOLS("/usr/local/lsws/conf/httpd_config.conf", "hpsites", "/var/lib/hpanel/ols/main.conf")
		},
	}
	must(a.Tick())
}

// uninstallScript is install/uninstall.sh, copied by the installer.
const uninstallScript = "/opt/hpanel/bin/hpanel-uninstall"

// uninstallRoot is the root half of the panel's removal.
func uninstallRoot(cfgPath, cmd string, args []string) {
	if os.Geteuid() != 0 {
		log.Fatal(cmd + " rulează doar ca root")
	}
	cfg, err := config.Load(cfgPath)
	must(err)
	m := &notify.Mailer{Addr: cfg.SMTP.Addr, From: cfg.SMTP.From, KeyFile: panelKey(cfg)}
	g := &uninstall.Guard{
		Paths: uninstall.NewPaths(cfg.DataDir, stateDir), Gid: groupID("hpanel"), Host: cfg.Hostname, Email: cfg.SMTP.To,
		Send: func(to, subject, body string) error {
			if m.Addr == "" {
				return errors.New("serverul de e-mail nu e instalat")
			}
			return m.SendTo(to, subject, body)
		},
		Start: func(keepBackups bool) error {
			// Its own unit: the ones of the panel are removed on the way.
			run := []string{"--unit=hpanel-uninstall", "--collect", "--no-block", "--description=Remove hpanel", "/bin/bash", uninstallScript, "--run"}
			if keepBackups {
				run = append(run, "--keep-backups")
			}
			if out, err := exec.Command("systemd-run", run...).CombinedOutput(); err != nil {
				return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	}
	switch cmd {
	case "uninstall-apply":
		must(g.Apply())
	case "uninstall-code":
		_, err := g.SendCode(len(args) > 0 && args[0] == "keep-backups", "root, din linia de comandă")
		must(err)
		fmt.Println(cfg.SMTP.To)
	case "uninstall-check":
		code, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		_, err := g.Check(code)
		must(err)
	case "uninstall-list":
		uninstallList(cfg)
	default:
		log.Fatalf("comandă necunoscută: %s", cmd)
	}
}

// uninstallList prints what only the panel's own files know, one item per
// line with tabs: the databases, the ports it opened and the backup targets.
func uninstallList(cfg *config.Config) {
	if base, err := firewall.LoadBase("/etc/hpanel/firewall.json"); err == nil {
		rules, _ := firewall.LoadRules(filepath.Join(cfg.DataDir, "run", "firewall-rules.json"))
		tcp, udp := firewall.Ports(base, rules)
		for _, p := range tcp {
			if p != base.SSHPort { // never close the administrator's own way in
				fmt.Printf("port\t%d/tcp\n", p)
			}
		}
		for _, p := range udp {
			fmt.Printf("port\t%d/udp\n", p)
		}
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	list, err := st.Sites()
	must(err)
	for _, s := range list {
		dbs, err := st.Databases(s.ID)
		must(err)
		for _, d := range dbs {
			kind := "mariadb"
			if d.IsPostgres() {
				kind = "postgres"
			}
			fmt.Printf("%s\t%s\t%s\n", kind, d.Name, d.User)
		}
	}
	targets, err := st.BackupTargets()
	must(err)
	for _, t := range targets {
		var c backup.Config
		_ = json.Unmarshal([]byte(t.Config), &c)
		where := c.Path
		if t.Kind != "local" {
			where = t.Kind
		}
		fmt.Printf("backup\t%s\t%s\t%s\n", where, t.Password, t.Name)
	}
}

// shieldDaemon is the root half of the attack protection.
func shieldDaemon() {
	if os.Geteuid() != 0 {
		log.Fatal("shield-daemon rulează doar ca root (hpanel-shield.service)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	k := &shield.Kernel{
		Paths: shield.NewPaths("/var/lib/hpanel", stateDir), Gid: groupID("hpanel"),
		BasePath: "/etc/hpanel/firewall.json", RulesPath: "/var/lib/hpanel/run/firewall-rules.json",
	}
	log.Print("shield: pornit")
	k.Run(ctx)
}

// allowCmd puts an address on the allow list and lifts its ban.
func allowCmd(cfg *config.Config, ip string) {
	p, err := shield.ParsePrefix(ip)
	if err != nil {
		log.Fatal("folosire: hpanel allow <ip sau rețea>")
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	must((&shield.Engine{Store: st, Paths: shieldPaths(cfg)}).Allow(p, "din linia de comandă"))
	fmt.Printf("%s nu mai poate fi blocat\n", p)
}

// confirmIPCmd is the way back in when neither the e-mail nor the
// authenticator app works.
func confirmIPCmd(cfg *config.Config, cfgPath, user, ip string) {
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	if ip == "" && (user == "on" || user == "off") {
		must(st.SetSetting(web.SettingIPConfirm, user))
		fmt.Printf("confirmarea adreselor IP: %s\n", map[string]string{"on": "pornită", "off": "oprită"}[user])
		return
	}
	p, err := web.TrustPrefix(ip)
	if user == "" || err != nil {
		log.Fatal("folosire: hpanel confirm-ip <utilizator> <ip>  sau  hpanel confirm-ip off|on")
	}
	u, err := st.UserByName(user)
	if err != nil {
		log.Fatalf("utilizatorul %q nu există", user)
	}
	must(st.AddTrustedIP(u.ID, p, "", "cli"))
	st.AddAudit("server", "", "IP confirmat pentru "+u.Name+": "+p)
	base := filepath.Join(filepath.Dir(cfgPath), "firewall.json")
	if _, err := os.Stat(base); err == nil {
		run := filepath.Join(cfg.DataDir, "run")
		must(web.SyncFirewall(st, base, filepath.Join(run, "firewall-rules.json"), filepath.Join(run, "firewall-apply")))
	}
	fmt.Printf("%s e confirmat pentru %s\n", p, u.Name)
}

func termDaemon(args []string) {
	fs := flag.NewFlagSet("term-daemon", flag.ExitOnError)
	sock := fs.String("socket", term.Socket, "socket for the panel")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 {
		log.Fatal("term-daemon rulează doar ca root (hpanel-term.service)")
	}
	self, err := os.Executable()
	must(err)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d := &term.Daemon{Socket: *sock, Gid: groupID("hpanel"), Self: self, Root: "/home"}
	log.Printf("terminal: ascult pe %s", *sock)
	must(d.Serve(ctx))
}

// siteUsersApply runs the panel's site user requests (root).
func siteUsersApply() {
	if os.Geteuid() != 0 {
		log.Fatal("siteusers-apply rulează doar ca root (hpanel-siteusers.service)")
	}
	a := &siteusers.Applier{
		Spool: "/var/lib/hpanel/run/siteusers", Result: filepath.Join(stateDir, "siteusers.json"),
		Root: "/home", Legacy: "/home/hpsites", LegacyUser: "hpsites",
		PanelUser: "hpanel", WebUsers: []string{"lswrkr", "hpsites"}, AppsUser: "hpapps",
		ResultGid: groupID("hpanel"),
	}
	if err := a.Apply(); err != nil {
		log.Fatal(err)
	}
}

// Linux Malware Detect, as installed by install/antivirus/setup-maldet.sh.
const (
	maldetDir    = "/usr/local/maldetect"
	malwareSites = "/home"
)

func malwareClient(dataDir string) *malware.Client {
	return &malware.Client{Spool: filepath.Join(dataDir, "run", "malware"), State: filepath.Join(stateDir, "malware"),
		Root: malwareSites, QDir: filepath.Join(maldetDir, "quarantine")}
}

func malwareRoot(cmd string) {
	if os.Geteuid() != 0 {
		log.Fatal(cmd + " rulează doar ca root (hpanel-malware.service)")
	}
	r := &malware.Runner{
		Maldet: filepath.Join(maldetDir, "maldet"), Install: maldetDir, Spool: "/var/lib/hpanel/run/malware",
		State: filepath.Join(stateDir, "malware"), Root: malwareSites, QDir: filepath.Join(maldetDir, "quarantine"),
		Gid: groupID("hpanel"), ClamDB: clamDB(),
	}
	ctx := context.Background()
	var err error
	if cmd == "malware-scan" {
		err = r.Scheduled(ctx)
	} else {
		err = r.Apply(ctx)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// clamDB is ClamAV's database directory, where LMD links its signatures.
func clamDB() string {
	for _, d := range []string{"/var/lib/clamav", "/var/clamav", "/usr/share/clamav"} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return ""
}

// pythonLogs holds the output of the Python and Rust sites, written by the daemon.
const pythonLogs = "/var/log/hpanel-python"

// pythonDaemon keeps the Python and Rust sites running (root).
func pythonDaemon() {
	if os.Geteuid() != 0 {
		log.Fatal("python-daemon rulează doar ca root (hpanel-python.service)")
	}
	syscall.Umask(0o027)
	self, err := os.Executable()
	must(err)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d := &pyapp.Daemon{File: "/var/lib/hpanel/run/pyapps.json", Status: filepath.Join(stateDir, "pyapps.json"),
		LogDir: pythonLogs, Root: "/home", Self: self}
	log.Print("python: pornit")
	d.Run(ctx)
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func groupID(name string) int {
	g, err := user.LookupGroup(name)
	if err != nil {
		return -1
	}
	id, err := strconv.Atoi(g.Gid)
	if err != nil {
		return -1
	}
	return id
}

// firewallSeed allows SSH and SFTP from the given addresses, once: the
// installer passes the admin's current addresses so closing SSH by default
// does not lock them out. Later runs (updates) change nothing.
func unbanCmd(cfg *config.Config, ip string) {
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	if ip == "" {
		// No address: list the bans.
		bans, err := st.IPBans(time.Now())
		must(err)
		for _, b := range bans {
			until := "permanent"
			if !b.Permanent() {
				until = "până la " + b.Until.Format("2006-01-02 15:04")
			}
			fmt.Printf("%s\t%s\t%s\n", b.IP, until, b.Reason)
		}
		if len(bans) == 0 {
			fmt.Println("niciun IP blocat")
		}
		return
	}
	e := &shield.Engine{Store: st, Paths: shieldPaths(cfg)}
	if ip == "all" {
		n, err := e.UnblockAll()
		must(err)
		fmt.Printf("%d blocări șterse\n", n)
		return
	}
	if err := e.Unblock(ip); err != nil {
		log.Fatal("folosire: hpanel unban [<ip>|all] (fără IP: lista blocărilor)")
	}
	fmt.Printf("%s deblocat\n", ip)
}

func firewallSeed(cfg *config.Config, cfgPath string, ips []string) {
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	if st.Setting("firewall_seeded") != "" {
		fmt.Println("firewall: regulile inițiale există deja")
	} else {
		base, err := firewall.LoadBase(filepath.Join(filepath.Dir(cfgPath), "firewall.json"))
		must(err)
		for _, ip := range ips {
			src, err := firewall.NormalizeSource(ip)
			if err != nil || src == "" {
				continue
			}
			for _, p := range []int{base.SSHPort, base.SFTPPort} {
				if p > 0 {
					if err := st.AddFirewallRule(store.FirewallRule{Port: p, Proto: "tcp", Source: src, Note: "adăugat la instalare"}); err != nil && !errors.Is(err, store.ErrRuleExists) {
						log.Fatal(err)
					}
				}
			}
			fmt.Printf("firewall: SSH și SFTP permise pentru %s\n", src)
		}
		must(st.SetSetting("firewall_seeded", time.Now().UTC().Format(time.RFC3339)))
	}
	must(web.SyncFirewallRules(st, filepath.Join(filepath.Dir(cfgPath), "firewall.json"), filepath.Join(cfg.DataDir, "run", "firewall-rules.json")))
}

// lswsDir derives /usr/local/lsws from the default lsphp binary
// (<lsws>/lsphpXY/bin/lsphp).
func lswsDir(phpBin string) string {
	if phpBin == "" {
		return ""
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(phpBin)))
}

// suspendedDir is where the "suspended temporarily" page lives: next to the
// ACME challenge dir (/srv/hpanel), which the OLS workers can read.
func suspendedDir(cfg *config.Config) string {
	if cfg.OLS.SuspendedDir != "" {
		return cfg.OLS.SuspendedDir
	}
	const tail = "/acme/.well-known/acme-challenge"
	if d := strings.TrimSuffix(filepath.Clean(cfg.OLS.ChallengeDir), tail); d != filepath.Clean(cfg.OLS.ChallengeDir) {
		return filepath.Join(d, "suspended")
	}
	return ""
}
