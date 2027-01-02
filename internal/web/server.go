// Package web is the panel's HTTP interface. It listens on loopback only;
// OpenLiteSpeed terminates TLS on :443 and proxies to it.
package web

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/gate"
	"github.com/vadikonline1/shared-hosting/internal/pagecache"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/captcha"
	"github.com/vadikonline1/shared-hosting/internal/notify"
	"github.com/vadikonline1/shared-hosting/internal/osupdate"
	"github.com/vadikonline1/shared-hosting/internal/shield"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
	"github.com/vadikonline1/shared-hosting/internal/uninstall"
)

//go:embed templates/*.html
var rawTplFS embed.FS

var tplFS = versioned(rawTplFS)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	Auth      *auth.Auth
	Sites     *sites.Manager
	Store     *store.Store
	PanelHost string
	PHP       string
	// Secure marks the session cookie Secure. True in production (OLS
	// serves HTTPS); tests turn it off.
	Secure bool
	// SFTPListen is shown on site pages (e.g. ":2222").
	SFTPListen string
	// Getenv reads captcha keys from the environment (os.Getenv when nil).
	Getenv func(string) string
	// UpdateStatus is the file install/update.sh writes; UpdateTrigger the
	// file hpanel-update.path watches. Empty: the updates card is hidden.
	UpdateStatus, UpdateTrigger string
	// OS are the files of the system updates. The card is hidden until root
	// has reported once (the dev stack has no such unit).
	OS osupdate.Paths
	// Uninstall removes the whole panel, after a code that root mails.
	Uninstall uninstall.Paths
	// Firewall: Base is root's file (public ports); Rules the file the panel
	// writes and Trigger the one hpanel-firewall-apply.path watches; Status
	// root's result. Empty FirewallRules: the firewall page is hidden.
	FirewallBase, FirewallRules, FirewallTrigger, FirewallStatus string
	// Shield is the attack protection (nil: no managed firewall).
	Shield *shield.Engine
	// DNSStatus is root's result of loading the local DNS zones.
	DNSStatus string
	// TermSocket is hpanel-term's socket ("" = no web terminal).
	TermSocket string
	// DBAdmin serves phpMyAdmin and pgAdmin (nil: neither is installed).
	DBAdmin *DBAdmin
	// SysInfo reads the server's resources for the dashboard (the real
	// /proc and / when nil).
	SysInfo func() sysinfo.Info
	// Mailer sends e-mail login links (nil: links are not offered).
	Mailer *notify.Mailer
	// AdminEmail is the address given at installation, suggested to an
	// administrator who has none in their account.
	AdminEmail string
	// Channels are the users' own notification channels (nil: not offered).
	Channels *notify.Personal
	// TelegramURL replaces https://api.telegram.org (tests).
	TelegramURL string
	// UploadDir holds large forms while their parts arrive (parts.go).
	UploadDir string

	parts bodyParts
	pages map[string]*template.Template
}

type ctxKey int

const (
	csrfKey ctxKey = iota
	userKey
	tokenKey
	accessKey
)

// user returns the logged-in user (nil on public pages).
func user(r *http.Request) *store.User {
	u, _ := r.Context().Value(userKey).(*store.User)
	return u
}

func humanSize(v any) string {
	var n int64
	switch x := v.(type) {
	case int64:
		n = x
	case uint64:
		n = int64(x)
	case int:
		n = int64(x)
	}
	switch {
	case n >= 1<<40:
		return fmt.Sprintf("%.1f TiB", float64(n)/(1<<40))
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

var funcs = template.FuncMap{
	"size":          humanSize,
	"addrs":         func(s string) string { return strings.ReplaceAll(s, ",", ", ") },
	"genpass":       genPassword,
	"ttl":           pagecache.TTLName,
	"lines":         func(l []string) string { return strings.Join(l, "\n") },
	"extHelp":       func(k string) string { return phpExtHelp[k] },
	"mode":          func(m fs.FileMode) string { return fmt.Sprintf("%04o", uint32(m.Perm())) },
	"time":          func(t time.Time) string { return t.Format("2006-01-02 15:04") },
	"schedName":     backup.ScheduleName,
	"autoName":      sites.AutoName,
	"malwareStatus": malwareStatus,
	"ruleName":      shield.RuleName,
	"attackKinds":   shield.AttackKinds,
	"healthRoute":   sites.RouteLine,
	"holdReason":    sites.HoldReason,
	"vulnSeverity":  sites.VulnSeverity,
	"vulnAdvice":    sites.VulnAdvice,
	"vulnEco":       vulnEco,
	"mailScore":     mailScore,
	"join":          strings.Join,
	"list":          func(v ...string) []string { return v },
	"hasPrefix":     strings.HasPrefix,
	// dict passes several values to a template: "Name", value, ...
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	},
	"uptime": sysinfo.Uptime,
	// initial is the first letter of a name, upper-cased, for avatars.
	"initial": func(name string) string {
		for _, r := range name {
			return strings.ToUpper(string(r))
		}
		return "?"
	},
	// level names how full a resource is, for colouring meters.
	"level": func(p int) string {
		switch {
		case p >= 90:
			return "bad"
		case p >= 75:
			return "warn"
		}
		return "ok"
	},
	// pathLinks gives the directories on the way to p, p included.
	"pathLinks": func(p string) (out []struct{ Name, Path string }) {
		for i, c := range p + "/" {
			if c == '/' && p != "." {
				out = append(out, struct{ Name, Path string }{path.Base(p[:i]), p[:i]})
			}
		}
		return out
	},
	"base":      path.Base,
	"isArchive": files.IsArchive,
	"parent": func(p string) string {
		if i := strings.LastIndex(p, "/"); i > 0 {
			return p[:i]
		}
		return "."
	},
}

func (s *Server) Handler() (http.Handler, error) {
	s.initParts()
	s.pages = map[string]*template.Template{}
	for _, p := range []string{"login", "login2fa", "loginemail", "dashboard", "sites", "site", "files", "edit", "logs", "settings", "backups", "sitebackups", "install", "laravel", "wordpress", "opencloud", "account", "users", "firewall", "services", "terminal", "quarantine", "maillog", "malware", "shield", "dbfull", "health", "uninstall", "vulns", "attacks", "access", "view", "cfzones", "cfimport"} {
		t, err := template.New("layout.html").Funcs(funcs).Funcs(template.FuncMap{"https": s.https, "domains": s.domains, "subSites": s.subSites}).ParseFS(tplFS, "templates/layout.html", "templates/partials.html", "templates/channels.html", "templates/"+p+".html")
		if err != nil {
			return nil, err
		}
		s.pages[p] = t
	}

	mux := http.NewServeMux()
	mux.Handle("GET /static/", serveStatic())
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /hooks/git/{id}/{secret}", s.gitHook)
	mux.HandleFunc("POST /hooks/update/{secret}", s.updateHook)
	mux.HandleFunc("POST /login/2fa", s.login2FA)
	mux.HandleFunc("GET /login/email", s.loginEmailPage)
	mux.HandleFunc("POST /login/email", s.loginEmail)
	mux.HandleFunc("GET /login/link", s.loginLinkPage)
	mux.HandleFunc("POST /login/link", s.loginLink)
	mux.HandleFunc("GET /access/link", s.accessLinkPage)
	mux.HandleFunc("POST /access/link", s.accessLink)
	mux.HandleFunc("GET "+pagecache.PurgePath+"{token}", s.pageCachePurge)
	mux.HandleFunc(gate.Path, s.gatePage)
	mux.HandleFunc("GET "+gate.Path+"question", s.gateQuestion)
	mux.HandleFunc("POST "+gate.Path+"answer", s.gateAnswer)

	authed := http.NewServeMux()
	authed.HandleFunc("POST /logout", s.logout)
	authed.HandleFunc("GET /access", s.accessPage)
	authed.HandleFunc("POST /access/{op}", s.accessOp)
	authed.HandleFunc("GET /view", s.viewPage)
	authed.HandleFunc("GET /{$}", s.dashboard)
	authed.HandleFunc("GET /sites", s.sitesPage)
	authed.HandleFunc("POST /sites", adminOnly(s.createSite))
	authed.HandleFunc("POST /panel/ssl", adminOnly(s.panelSSL))
	authed.HandleFunc("POST /sites/subdomain", s.addSubdomain)
	authed.HandleFunc("GET /sites/{id}", s.site)
	authed.HandleFunc("POST /sites/{id}/hosts", adminOnly(s.siteHostAdd))
	authed.HandleFunc("POST /sites/{id}/hosts/{host}/{op}", s.siteHostOp)
	authed.HandleFunc("POST /sites/{id}/hosts/{host}/empty", s.siteHostEmpty)
	authed.HandleFunc("POST /sites/{id}/hosts/{host}/redirect", s.siteHostRedirect)
	authed.HandleFunc("POST /sites/{id}/domain-dir", s.siteDomainDir)
	authed.HandleFunc("POST /sites/{id}/php", adminOnly(s.sitePHP))
	authed.HandleFunc("POST /sites/{id}/php/{op}", s.sitePHPSet)
	authed.HandleFunc("POST /settings/php/{op}", adminOnly(s.phpDefaults))
	authed.HandleFunc("POST /sites/{id}/cache", s.pageCacheSave)
	authed.HandleFunc("POST /sites/{id}/cache/{op}", s.pageCacheOp)
	authed.HandleFunc("POST /sites/{id}/bots", s.siteBotsSave)
	authed.HandleFunc("POST /sites/{id}/waf", s.siteWAFSave)
	authed.HandleFunc("POST /sites/{id}/waf/allow", s.siteWAFAllow)
	authed.HandleFunc("POST /sites/{id}/waf/forget", s.siteWAFForget)
	authed.HandleFunc("POST /settings/cache", adminOnly(s.pageCacheDefaults))
	authed.HandleFunc("POST /sites/{id}/wildcard", adminOnly(s.siteWildcard))
	authed.HandleFunc("POST /sites/{id}/suspend", s.siteSuspend)
	authed.HandleFunc("POST /sites/{id}/restart", s.siteRestart)
	authed.HandleFunc("POST /sites/{id}/delete", adminOnly(s.deleteSite))
	authed.HandleFunc("POST /sites/{id}/ssl", s.siteSSL)
	authed.HandleFunc("POST /sites/{id}/db", s.createDB)
	authed.HandleFunc("POST /sites/{id}/db/{db}/delete", s.deleteDB)
	authed.HandleFunc("GET /sites/{id}/db/{db}/full", s.dbFull)
	authed.HandleFunc("POST /sites/{id}/db/{db}/full", s.dbFull)
	authed.HandleFunc("POST /sites/{id}/app", s.appUpdate)
	authed.HandleFunc("POST /sites/{id}/app/{action}", s.appAction)
	authed.HandleFunc("POST /sites/{id}/docker/{host}", adminOnly(s.dockerSave))
	authed.HandleFunc("POST /sites/{id}/docker/{host}/{op}", s.dockerAction)
	authed.HandleFunc("POST /sites/{id}/dns", adminOnly(s.siteDNS))
	authed.HandleFunc("POST /sites/{id}/dns/local", adminOnly(s.dnsLocal))
	authed.HandleFunc("GET /sites/{id}/terminal", s.terminalPage)
	authed.HandleFunc("GET /ws/terminal/{id}", s.terminalWS)
	authed.HandleFunc("POST /sites/{id}/dns/records", s.dnsAdd)
	authed.HandleFunc("POST /sites/{id}/dns/records/{rec}", s.dnsEdit)
	authed.HandleFunc("POST /sites/{id}/dns/records/{rec}/delete", s.dnsDelete)
	authed.HandleFunc("POST /sites/{id}/dns/sync", adminOnly(s.dnsSync))
	authed.HandleFunc("POST /sites/{id}/dns/auto", s.dnsEditAuto)
	authed.HandleFunc("POST /sites/{id}/dns/restore", s.dnsRestore)
	authed.HandleFunc("POST /dns/sync", adminOnly(s.dnsSyncAll))
	authed.HandleFunc("GET /sites/{id}/logs", s.logs)
	authed.HandleFunc("GET /sites/{id}/logs/live", s.logsLive)
	authed.HandleFunc("GET /sites/{id}/logs/download", s.logDownload)
	authed.HandleFunc("POST /sites/{id}/cron", s.cronAdd)
	authed.HandleFunc("POST /sites/{id}/cron/{job}/{op}", s.cronOp)
	authed.HandleFunc("POST /sites/{id}/sftp", s.sftpAdd)
	authed.HandleFunc("POST /sites/{id}/sftp-temp", s.sftpTemp)
	authed.HandleFunc("POST /sites/{id}/git", s.gitSave)
	authed.HandleFunc("POST /sites/{id}/git/deploy", s.gitDeploy)
	authed.HandleFunc("POST /sites/{id}/git/variants", s.gitVariants)
	authed.HandleFunc("POST /sites/{id}/sftp/{user}/{op}", s.sftpOp)
	authed.HandleFunc("POST /sites/{id}/keys", s.keyAdd)
	authed.HandleFunc("POST /sites/{id}/keys/{key}/{op}", s.keyOp)
	authed.HandleFunc("POST /sites/{id}/mail/{op}", s.mailOp)
	authed.HandleFunc("POST /sites/{id}/mail/{kind}/{item}/{op}", s.mailItemOp)
	authed.HandleFunc("GET /sites/{id}/backups", s.siteBackups)
	authed.HandleFunc("GET /sites/{id}/backups/wordpress", s.wpImportState)
	authed.HandleFunc("POST /sites/{id}/backups/wordpress", s.wpImport)
	authed.HandleFunc("POST /sites/{id}/backups/{op}", s.siteBackupOp)
	authed.HandleFunc("GET /sites/{id}/wordpress", s.wordpressPage)
	authed.HandleFunc("GET /sites/{id}/wordpress/state", s.wordpressState)
	authed.HandleFunc("POST /sites/{id}/wordpress/{op}", s.wordpressOp)
	authed.HandleFunc("GET /sites/{id}/install", s.installPage)
	authed.HandleFunc("POST /sites/{id}/install", s.install)
	authed.HandleFunc("GET /sites/{id}/laravel", s.laravelPage)
	authed.HandleFunc("GET /sites/{id}/laravel/state", s.laravelState)
	authed.HandleFunc("POST /sites/{id}/laravel/{op}", s.laravelOp)
	authed.HandleFunc("GET /sites/{id}/opencloud", s.cloudPage)
	authed.HandleFunc("GET /sites/{id}/opencloud/state", s.cloudState)
	authed.HandleFunc("POST /sites/{id}/opencloud/{op}", s.cloudOp)
	authed.HandleFunc("GET /backups", adminOnly(s.backupsPage))
	authed.HandleFunc("POST /backups/targets", adminOnly(s.backupTargetAdd))
	authed.HandleFunc("POST /backups/targets/{id}/{op}", adminOnly(s.backupTargetOp))
	authed.HandleFunc("POST /backups/schedule", adminOnly(s.backupSchedule))
	authed.HandleFunc("GET /settings", adminOnly(s.settingsPage))
	authed.HandleFunc("POST /settings", adminOnly(s.saveSettings))
	authed.HandleFunc("GET /settings/cloudflare", adminOnly(s.cfZonesPage))
	authed.HandleFunc("GET /settings/cloudflare/import", adminOnly(s.cfImportPage))
	authed.HandleFunc("POST /settings/cloudflare/import", adminOnly(s.cfImport))
	authed.HandleFunc("GET /settings/cloudflare/before/{zone}", adminOnly(s.cfBefore))
	authed.HandleFunc("POST /settings/cloudflare/protect/{op}", adminOnly(s.cfProtectOp))
	authed.HandleFunc("POST /settings/update", adminOnly(s.checkUpdate))
	authed.HandleFunc("POST /settings/system", adminOnly(s.saveSystem))
	authed.HandleFunc("POST /settings/system/{op}", adminOnly(s.systemOp))
	authed.HandleFunc("GET /settings/uninstall", adminOnly(s.uninstallPage))
	authed.HandleFunc("POST /settings/uninstall/{op}", adminOnly(s.uninstallOp))
	authed.HandleFunc("GET /firewall", adminOnly(s.firewallPage))
	authed.HandleFunc("GET /health", s.healthPage)
	authed.HandleFunc("POST /health/check", s.healthCheck)
	authed.HandleFunc("POST /health/settings", adminOnly(s.healthSettings))
	authed.HandleFunc("POST /health/certs/scan", adminOnly(s.certScan))
	authed.HandleFunc("POST /health/certs/mute", adminOnly(s.certMute))
	authed.HandleFunc("POST /sites/{id}/health", s.healthOptions)
	authed.HandleFunc("GET /vulns", s.vulnsPage)
	authed.HandleFunc("POST /vulns/scan", adminOnly(s.vulnScanAll))
	authed.HandleFunc("POST /vulns/settings", adminOnly(s.vulnSettings))
	authed.HandleFunc("POST /sites/{id}/vulns/{op}", s.vulnOp)
	authed.HandleFunc("GET /services", adminOnly(s.servicesPage))
	authed.HandleFunc("GET /malware", adminOnly(s.malwarePage))
	authed.HandleFunc("POST /malware/scan", adminOnly(s.malwareScan))
	authed.HandleFunc("POST /malware/{hit}/{op}", adminOnly(s.malwareOp))
	authed.HandleFunc("POST /sites/{id}/malware-scan", s.siteMalwareScan)
	authed.HandleFunc("GET /maillog", adminOnly(s.mailLogPage))
	authed.HandleFunc("GET /maillog/{msg}", adminOnly(s.mailLogMessage))
	authed.HandleFunc("POST /maillog/settings", adminOnly(s.mailLogSettings))
	authed.HandleFunc("POST /maillog/alerts/{alert}/close", adminOnly(s.mailAlertClose))
	authed.HandleFunc("GET /sites/{id}/maillog", s.siteMailLog)
	authed.HandleFunc("GET /sites/{id}/maillog/{msg}", s.siteMailLogMessage)
	authed.HandleFunc("GET /quarantine", adminOnly(s.quarantinePage))
	authed.HandleFunc("POST /quarantine/defaults", adminOnly(s.quarantineDefaults))
	authed.HandleFunc("POST /quarantine/noauth", adminOnly(s.quarantineNoAuth))
	authed.HandleFunc("POST /quarantine/add", adminOnly(s.quarantineAdd))
	authed.HandleFunc("POST /quarantine/{qid}/release", adminOnly(s.quarantineRelease))
	authed.HandleFunc("GET /quarantine/msg/{msg}", adminOnly(s.heldMessage))
	authed.HandleFunc("POST /quarantine/msg/{msg}/{op}", adminOnly(s.heldMessageOp))
	authed.HandleFunc("POST /sites/{id}/outmail", adminOnly(s.siteOutmail))
	authed.HandleFunc("POST /services/auto", adminOnly(s.servicesAuto))
	authed.HandleFunc("POST /services/{unit}/{action}", adminOnly(s.serviceOp))
	authed.HandleFunc("POST /firewall", adminOnly(s.firewallAdd))
	authed.HandleFunc("GET /shield", adminOnly(s.shieldPage))
	authed.HandleFunc("POST /shield/{op}", adminOnly(s.shieldOp))
	authed.HandleFunc("GET /attacks", s.attacksPage)
	authed.HandleFunc("POST /attacks/settings", adminOnly(s.attackSettings))
	authed.HandleFunc("POST /firewall/{id}/delete", adminOnly(s.firewallDelete))
	authed.HandleFunc("GET /account", s.accountPage)
	authed.HandleFunc("GET /account/totp.png", s.totpQR)
	authed.HandleFunc("POST /account/{op}", s.accountOp)
	authed.HandleFunc("POST /account/notify/{kind}/{op}", s.channelOp)
	authed.HandleFunc("GET /users", adminOnly(s.usersPage))
	authed.HandleFunc("POST /users", adminOnly(s.userAdd))
	authed.HandleFunc("POST /users/{uid}/{op}", adminOnly(s.userOp))
	authed.HandleFunc("POST /sites/{id}/secrets/{op}", s.secretsOp)
	authed.HandleFunc("GET /sites/{id}/files", s.files)
	authed.HandleFunc("GET /sites/{id}/files/edit", s.editFile)
	authed.HandleFunc("GET /sites/{id}/files/dirs", s.fileDirs)
	authed.HandleFunc("GET /sites/{id}/files/download", s.download)
	authed.HandleFunc("POST /sites/{id}/files/{op}", s.fileOp)
	mux.HandleFunc(dbAdminPrefix+"{db}/{path...}", s.dbAdmin)
	mux.Handle("/", s.requireAuth(authed))

	return securityHeaders(mux), nil
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie(auth.CookieName)
		var token string
		if c != nil {
			token = c.Value
		}
		u, csrf, ok := s.Auth.Session(token)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// From an address that isn't confirmed only the confirmation and
		// the view-only page can be reached.
		acc := s.accessOf(r, u, token)
		if !acc.allows(r) {
			s.refuseAccess(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == partsURL {
			if !auth.CSRFValid(csrf, r.Header.Get("X-CSRF")) {
				http.Error(w, "token CSRF invalid, reîncarcă pagina", http.StatusForbidden)
				return
			}
			s.parts.receive(w, r, auth.TokenHash(token), maxBody)
			return
		}
		if r.Method == http.MethodPost {
			limit := int64(maxDirect)
			if hasParts(r) {
				whole, f, err := s.parts.swap(r, auth.TokenHash(token))
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				defer f.Close()
				r, limit = whole, maxBody
				// The server removes only the files of its own request.
				defer func() {
					if whole.MultipartForm != nil {
						_ = whole.MultipartForm.RemoveAll()
					}
				}()
			}
			// Uploads are multipart; ParseMultipartForm makes FormValue see them.
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
				if err := r.ParseMultipartForm(32 << 20); err != nil {
					http.Error(w, "upload prea mare sau invalid", http.StatusBadRequest)
					return
				}
			}
			if !auth.CSRFValid(csrf, r.FormValue("csrf")) {
				http.Error(w, "token CSRF invalid, reîncarcă pagina", http.StatusForbidden)
				return
			}
		}
		if s.Shield != nil && u.IsAdmin() && acc.Level == accessFull {
			s.Shield.SeenAdmin(u.Name, clientIP(r))
		}
		ctx := r.Context()
		// A change goes on to its end also when the page is closed meanwhile:
		// stopped halfway it would leave a site half made or a locked backup.
		// The database tools stop with their page.
		if r.Method == http.MethodPost && !strings.HasPrefix(r.URL.Path, dbAdminPrefix) {
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Hour)
			defer cancel()
			ctx = c
		}
		ctx = context.WithValue(ctx, csrfKey, csrf)
		ctx = context.WithValue(ctx, accessKey, acc)
		ctx = context.WithValue(ctx, userKey, u)
		ctx = context.WithValue(ctx, tokenKey, token)
		next.ServeHTTP(w, r.WithContext(ctx))
		// Who did what: every change is a POST. Form values (passwords,
		// file contents) are not recorded.
		if r.Method == http.MethodPost {
			s.Store.AddAudit(u.Name, clientIP(r), r.URL.Path)
		}
	})
}

// adminOnly refuses clients.
func adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u := user(r); u == nil || !u.IsAdmin() {
			http.Error(w, "acces permis doar administratorilor", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// clientIP trusts X-Forwarded-For only from the local OLS proxy.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	return host
}

type page struct {
	Path     string
	Firewall bool
	User     string
	Admin    bool
	Title    string
	Apps     bool
	// H is the domain that a page of a site is about.
	H         *hostView
	CSRF      string
	Login     string // loginMark
	PanelHost string
	Flash     string
	Error     string
	Data      any
	// Quarantined: sites in mail quarantine (admins; sidebar badge).
	Quarantined int
	// MailAlerts: senders that look like spam (admins; sidebar badge).
	MailAlerts int
	// Malware: open antivirus detections (admins; sidebar badge).
	Malware int
	// Down: domains reported down (admins; sidebar badge).
	Down int
	// Vulnerable: sites paused for a vulnerability (admins; sidebar badge).
	Vulnerable int
	// Attacks: the user's sites under a big attack now (badge and banner).
	Attacks []attackView
	// Limited: the address isn't confirmed; the menu has nothing to offer.
	Limited bool
	// AskConfirm: the user has no way to confirm addresses yet.
	AskConfirm bool
	// ShieldOn: the panel watches for attacks.
	ShieldOn bool
	// WAFOn: the web server has the web filter.
	WAFOn bool
}

// https reports whether a site's domain is on HTTPS, with its own certificate
// or its parent domain's.
// domains lists a site's domains for the menus of its header.
func (s *Server) domains(site *store.Site) domainMenu {
	list, _ := s.Sites.HostStates(site.ID)
	d := domainMenu{All: list}
	for _, h := range list {
		if h.Stopped {
			d.Off = append(d.Off, h)
		} else {
			d.On = append(d.On, h)
		}
	}
	return d
}

type domainMenu struct{ All, On, Off []sites.HostState }

func (s *Server) https(site *store.Site) bool {
	return site.SSL || s.Sites.SharedCert(site.Domain) != ""
}

// loginMark names a login without giving away its token: the browser keeps it
// next to the warnings closed during that login (static/app.js).
func loginMark(csrf string) string {
	if csrf == "" {
		return ""
	}
	h := sha256.Sum256([]byte("login|" + csrf))
	return hex.EncodeToString(h[:8])
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, data any, flash, errMsg string) {
	csrf, _ := r.Context().Value(csrfKey).(string)
	if c, err := r.Cookie(flashCookie); err == nil {
		http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: "", Path: "/", MaxAge: -1})
		if v, err := url.QueryUnescape(c.Value); err == nil {
			kind, msg, _ := strings.Cut(v, "|")
			if kind == "err" && errMsg == "" {
				errMsg = msg
			} else if kind == "ok" && flash == "" {
				flash = msg
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	p := page{}
	if m, ok := data.(map[string]any); ok && s.Sites != nil {
		if site, ok := m["Site"].(*store.Site); ok && site != nil {
			if p.H, _ = m["H"].(*hostView); p.H == nil {
				p.H = s.hostView(r, site, s.askedHost(r, site))
			}
			if p.H.ID != 0 {
				title = strings.Replace(title, site.Domain, p.H.Host, 1)
			}
		}
	}
	if u := user(r); u != nil {
		p.User, p.Admin = u.Name, u.IsAdmin()
		p.Limited = accessFrom(r).Level != accessFull
		p.AskConfirm = !p.Limited && !u.CanConfirm() && s.ipConfirmOn()
		if p.Admin && !p.Limited {
			q, _ := s.Store.QuarantinedSites()
			p.Quarantined = len(q)
			p.MailAlerts = s.Store.OpenMailAlerts()
			p.Malware = s.Store.OpenMalwareCount(0)
			p.Down = s.Store.DownHosts()
			p.Vulnerable = s.Store.VulnBlockCount()
		}
		if !p.Limited {
			p.Attacks = s.attacksNow(u)
		}
	}
	if err := s.pages[name].Execute(w, page{H: p.H, Limited: p.Limited, AskConfirm: p.AskConfirm, Attacks: p.Attacks, ShieldOn: s.Shield != nil, WAFOn: s.Sites != nil && s.Sites.WAFOn(), Quarantined: p.Quarantined, MailAlerts: p.MailAlerts, Malware: p.Malware, Down: p.Down, Vulnerable: p.Vulnerable, Path: r.URL.Path, User: p.User, Admin: p.Admin, Title: title, Apps: s.Sites != nil && s.Sites.Apps != nil, CSRF: csrf, Login: loginMark(csrf), PanelHost: s.PanelHost, Flash: flash, Error: errMsg, Data: data, Firewall: s.FirewallRules != ""}); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

// captcha returns the login captcha settings (off when no keys are set).
func (s *Server) captcha() captcha.Config {
	env := s.Getenv
	if env == nil {
		env = os.Getenv
	}
	return captcha.Resolve(s.Store.Setting, env)
}

// timeNow is replaced in tests.
var timeNow = time.Now

const flashCookie = "hpanel_flash"

// back redirects after a POST and carries the outcome in a one-shot cookie,
// so messages can't be injected through a crafted link.
func back(w http.ResponseWriter, r *http.Request, to string, err error, ok string) {
	v := ""
	if err != nil {
		log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
		v = "err|" + err.Error()
	} else if ok != "" {
		v = "ok|" + ok
	}
	if v != "" {
		http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: urlq(v), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	http.Redirect(w, r, keepHost(r, to), http.StatusSeeOther)
}

func idParam(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(r.PathValue(name), 10, 64)
}

func (s *Server) siteFromPath(w http.ResponseWriter, r *http.Request) (*store.Site, bool) {
	id, err := idParam(r, "id")
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	// A client gets the same answer for a site that is not theirs as for
	// one that does not exist.
	if u := user(r); u == nil || (!u.IsAdmin() && !s.Store.CanAccess(u.ID, id)) {
		http.NotFound(w, r)
		return nil, false
	}
	site, err := s.Store.Site(id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, false
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	return site, true
}
