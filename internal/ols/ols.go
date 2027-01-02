// Package ols renders OpenLiteSpeed configuration for the panel and its sites
// and asks for a graceful reload.
//
// The panel never edits httpd_config.conf. The installer adds one line to it,
//
//	include /usr/local/lsws/conf/hpanel/main.conf
//
// and the panel owns that directory. A reload is requested by writing to a
// trigger file; a root systemd path unit (installed once) sees the change and
// runs "lswsctrl restart". The panel holds no sudo rights for this.
package ols

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gate"
	"github.com/vadikonline1/shared-hosting/internal/pagecache"
	"github.com/vadikonline1/shared-hosting/internal/waf"
)

// Site is everything the templates need to know about one site.
type Site struct {
	// User runs the site's PHP (extUser/extGroup); "" = the server user.
	User       string
	Domain     string
	Slug       string
	Kind       string // "php", "static", "proxy", "node", "docker", "python", "rust"
	PanelAlias bool
	Webmail    bool // webmail.<domain>, when the webmail is installed
	SSL        bool
	// Upstream is host:port for proxied kinds (proxy/node/docker/python/rust).
	Upstream string
	// StaticDir and MediaDir, inside the site's app/, are served directly at
	// /static/ and /media/ (python, rust).
	StaticDir, MediaDir string
	// Wildcard maps *.<domain> to the site too (exact hosts, such as the
	// panel aliases, still match first).
	Wildcard bool
	// PHPBinary overrides Renderer.PHPBinary (per-site PHP version).
	PHPBinary string
	// DisableFunctions is a validated comma list for disable_functions.
	DisableFunctions string
	// PHPIniDir holds the site's extensions and php.ini values ("" = the
	// server's); PHPIniHash changes with them.
	PHPIniDir, PHPIniHash string
	// Cloud is a file sharing application (OpenCloud): the names in its
	// addresses are those of the users' files.
	Cloud bool
	// Suspended sites serve only the suspended page (Renderer.SuspendedDir).
	Suspended bool
	// Restart is bumped to start a fresh lsphp process.
	Restart int
	// Secrets refuses the names that package files moves to private_html,
	// also before they are found and when HideFiles is off.
	Secrets bool
	// DenyPaths, relative to the served directory, are refused (moved
	// secrets of a site without its own user).
	DenyPaths []string
	// DenyDirs, in the served directory, belong to other domains of the site.
	DenyDirs []string

	// SiteDomain names the site directory when Domain is one more domain of
	// an existing site ("" = Domain).
	SiteDomain string
	// DocRoot is the served directory, relative to the site ("" = public_html).
	DocRoot string
	// CertDomain is whose certificate to use ("" = Domain).
	CertDomain string
	// NoWWW: www.<domain> is not served (subdomains).
	NoWWW bool
	// NoHtaccess: DocRoot holds the source of the containers behind Upstream,
	// not a website.
	NoHtaccess bool
	// MountPath ("/api/") is answered by the containers at MountUpstream, the
	// rest by the website.
	MountPath, MountUpstream string

	// Gate are the cookies that let a visitor in (package gate); empty = the
	// site is open to all.
	Gate []string
	// BotRules are rewrite rules that refuse robots (package bots).
	BotRules string

	// WAFRules is the site's rules file for the web filter (package waf);
	// "" = off. Domains of a site share it: WAFKey is the site's slug.
	WAFRules, WAFKey string

	// Cache is the page cache of a PHP site.
	Cache Cache

	// WPAllow are the only addresses that reach WordPress's login and
	// administration (empty = everyone). WPXMLRPC closes xmlrpc.php too.
	WPAllow  []string
	WPXMLRPC bool

	// Redirect sends all visitors elsewhere; the site's files are not served.
	Redirect Redirect
}

// Cache is what a vhost needs for the page cache (package pagecache).
type Cache struct {
	// Store is the site's own directory for kept pages ("" = OLS's own,
	// shared by all sites). OLS creates it. Pages are kept only when an
	// answer asks for it.
	Store string
	// Rules are rewrite rules that come before the site's; Prepend is the PHP file that
	// runs before the application. Both "" = the panel keeps no pages.
	Rules, Prepend string
}

// PrependDir is what the site's PHP may read besides its own files.
func (c Cache) PrependDir() string { return filepath.Dir(c.Prepend) + "/" }

// LogPrefix keeps the logs of a site's other domains apart, in the same logs/.
func (s Site) LogPrefix() string {
	if s.SiteDomain == "" || s.SiteDomain == s.Domain {
		return ""
	}
	return s.Domain + "-"
}

// PHPKey changes with the site's PHP binary and settings. It is part of the
// LSAPI socket name: detached lsphp processes survive a graceful OLS
// restart, so a new socket makes OLS start a fresh process with the new
// version and php.ini values (the old one exits when idle).
func (s Site) PHPKey() string {
	h := sha256.Sum256([]byte(fmt.Sprintf("2\x00%s\x00%s\x00%d\x00%s\x00%s", s.PHPBinary, s.DisableFunctions, s.Restart, s.PHPIniDir, s.PHPIniHash)))
	return hex.EncodeToString(h[:4])
}

type Renderer struct {
	ConfDir       string // panel-owned dir included from httpd_config.conf
	SitesRoot     string // /home/hpsites
	ChallengeDir  string
	SSLDir        string
	PanelHost     string
	PanelUpstream string
	PHPBinary     string
	// PHPIniDir and PHPIniHash are Site's, for the webmail and phpMyAdmin.
	PHPIniDir, PHPIniHash string
	DefaultCert           string
	DefaultKey            string
	ReloadTrigger         string

	// Webmail (SnappyMail). Empty WebmailRoot = not installed. Its PHP runs
	// as WebmailUser through a server-level extprocessor, so site PHP
	// (hpsites) cannot read its config or data.
	WebmailRoot string
	WebmailData string
	WebmailUser string

	// phpMyAdmin: PHP as PMAUser, served on the loopback address PMAListen
	// for the panel's proxy. Empty PMARoot = not installed.
	PMARoot, PMAData, PMAUser, PMAListen string

	// SuspendedDir holds the page served for suspended sites (written by
	// the panel, readable by the OLS workers).
	SuspendedDir string

	// ShieldLog is the web log of all sites and the panel, read by the
	// attack detection (package shield). It is outside the site
	// directories, so a site cannot forge it. Empty = none.
	ShieldLog string
	// Logs returns when the sites' logs are rotated, in MB, and how many days
	// the old ones stay (nil = 10 MB, 30 days). Package sitelogs does the rest.
	Logs func() (mb, days int)
	// WAFModule is the web server's ModSecurity module, WAFLog the file it
	// writes what it finds to. Without the module there is no web filter.
	WAFModule, WAFLog string
	// Shield returns the current rules of the attack protection (nil = none).
	Shield func() ShieldRules
}

// ShieldRules is the web server's part of the attack protection.
type ShieldRules struct {
	// Trusted proxies: the visitor's address is taken from their header.
	Trusted []string
	// Deny: blocked visitors behind those proxies, which the firewall
	// cannot tell apart.
	Deny []string
	// HideFiles refuses files that must never be public.
	HideFiles bool
}

// Allow renders the allow value of OLS's accessControl.
func (s ShieldRules) Allow() string {
	out := []string{"ALL"}
	for _, t := range s.Trusted {
		out = append(out, t+"T")
	}
	return strings.Join(out, ", ")
}

// ShieldLogFormat is read by shield.ParseWeb. What a visitor controls comes
// last, so it cannot pass for another field.
const ShieldLogFormat = `%a|%>s|%v|%r|%{User-Agent}i|%{CF-Connecting-IP}i`

// LogMB is the size above which the web server starts a new log file.
func (r *Renderer) LogMB() int {
	if r.Logs == nil {
		return 10
	}
	mb, _ := r.Logs()
	return mb
}

// LogDays is how long the web server keeps the old files.
func (r *Renderer) LogDays() int {
	if r.Logs == nil {
		return 30
	}
	_, days := r.Logs()
	return days
}

// WAFOn reports whether the web filter can work.
func (r *Renderer) WAFOn() bool {
	return r.WAFModule != "" && r.WAFLog != "" && fileExists(r.WAFModule) &&
		fileExists(filepath.Join(filepath.Dir(r.WAFModule), waf.BodyModule))
}

// WAFDir holds the web filter's rules.
func (r *Renderer) WAFDir() string { return filepath.Join(r.ConfDir, "waf") }

// writeWAF writes the web filter's rules. The log must exist before the web
// server opens it as root, so that it stays the panel's.
func (r *Renderer) writeWAF(sites []Site) error {
	f, err := os.OpenFile(r.WAFLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	files := waf.Files(r.WAFDir(), r.WAFLog)
	for _, s := range sites {
		if s.WAFRules != "" {
			files[waf.SiteFile(s.WAFKey)] = []byte(s.WAFRules)
		}
	}
	_, err = waf.Sync(r.WAFDir(), files, writeAtomic)
	return err
}

// WebmailOn reports whether the webmail is installed.
func (r *Renderer) WebmailOn() bool { return r.WebmailRoot != "" && r.WebmailUser != "" }

// PMAOn reports whether phpMyAdmin is installed.
func (r *Renderer) PMAOn() bool { return r.PMARoot != "" && r.PMAUser != "" && r.PMAListen != "" }

// PMAKey is WebmailKey for phpMyAdmin.
func (r *Renderer) PMAKey() string {
	h := sha256.Sum256([]byte(r.PHPBinary + "\x00" + r.PMAUser + "\x00" + r.PHPIniHash))
	return hex.EncodeToString(h[:4])
}

// WebmailHost is the webmail hostname of a domain (webmail.<domain>).
func WebmailHost(domain string) string { return "webmail." + domain }

// WebmailKey changes with the PHP binary, so a new socket makes OLS start a
// fresh lsphp after an upgrade (see Site.PHPKey).
func (r *Renderer) WebmailKey() string {
	h := sha256.Sum256([]byte(r.PHPBinary + "\x00" + r.WebmailUser + "\x00" + r.PHPIniHash))
	return hex.EncodeToString(h[:4])
}

// PHPVersions lists the lsphp versions installed under lswsDir, newest first
// (e.g. "8.5", "8.4"), from lsphpXY/bin/lsphp.
func PHPVersions(lswsDir string) []string {
	matches, _ := filepath.Glob(filepath.Join(lswsDir, "lsphp[0-9]*", "bin", "lsphp"))
	var out []string
	for _, m := range matches {
		num := strings.TrimPrefix(filepath.Base(filepath.Dir(filepath.Dir(m))), "lsphp")
		if len(num) < 2 || strings.Trim(num, "0123456789") != "" {
			continue
		}
		out = append(out, num[:1]+"."+num[1:])
	}
	sort.Slice(out, func(i, j int) bool { return versionLess(out[j], out[i]) })
	return out
}

func versionLess(a, b string) bool {
	pa, pb := strings.SplitN(a, ".", 2), strings.SplitN(b, ".", 2)
	for i := 0; i < 2; i++ {
		x, y := 0, 0
		if i < len(pa) {
			fmt.Sscan(pa[i], &x)
		}
		if i < len(pb) {
			fmt.Sscan(pb[i], &y)
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// PHPBinaryFor returns the lsphp binary of a version under lswsDir.
func PHPBinaryFor(lswsDir, version string) string {
	return filepath.Join(lswsDir, "lsphp"+strings.ReplaceAll(version, ".", ""), "bin", "lsphp")
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func (r *Renderer) SiteRoot(domain string) string { return filepath.Join(r.SitesRoot, domain) }

// CertPaths returns where a site's (or the panel's) certificate lives.
func (r *Renderer) CertPaths(domain string) (cert, key string) {
	d := filepath.Join(r.SSLDir, domain)
	return filepath.Join(d, "fullchain.pem"), filepath.Join(d, "key.pem")
}

// PanelHasCert reports whether a real certificate was issued for the panel host.
func (r *Renderer) PanelHasCert() bool {
	c, _ := r.CertPaths(r.PanelHost)
	_, err := os.Stat(c)
	return err == nil
}

// Hosts returns the hostnames a site answers on.
func Hosts(s Site) []string {
	h := []string{s.Domain}
	if !s.NoWWW {
		h = append(h, "www."+s.Domain)
	}
	if s.Wildcard {
		h = append(h, "*."+s.Domain)
	}
	return h
}

// PanelHosts returns the panel alias hostnames of a site.
func PanelHosts(s Site) []string { return []string{"panel." + s.Domain, "admin." + s.Domain} }

type mapping struct {
	VHost string
	Hosts string
}

type vhostRef struct {
	Name, Root, Conf string
	// NoScript stops the server-wide PHP handler from running .php files.
	NoScript bool
}

// RenderAll renders every vhost file and main.conf in memory, checks them
// (Validate), and only then writes them atomically and removes vhost files
// that no longer belong to a site. A config that fails the check is never
// written, so OLS keeps running on the previous one.
func (r *Renderer) RenderAll(sites []Site) error {
	vdir := filepath.Join(r.ConfDir, "vhosts")
	if err := os.MkdirAll(vdir, 0o750); err != nil {
		return err
	}
	want := map[string][]byte{}
	var rules ShieldRules
	if r.Shield != nil {
		rules = r.Shield()
	}

	panelCert, panelKey := r.DefaultCert, r.DefaultKey
	if r.PanelHasCert() {
		panelCert, panelKey = r.CertPaths(r.PanelHost)
	}

	var refs []vhostRef
	var httpMaps, httpsMaps []mapping

	// Main panel vhost.
	if err := r.writeVHost(vdir, "hpanel", panelTpl, map[string]any{
		"R": r, "Cert": panelCert, "Key": panelKey,
	}, want); err != nil {
		return err
	}
	panelRoot := filepath.Join(r.ConfDir, "panel-root")
	if err := os.MkdirAll(filepath.Join(panelRoot, "html"), 0o750); err != nil {
		return err
	}
	refs = append(refs, vhostRef{"hpanel", panelRoot, filepath.Join(vdir, "hpanel.conf"), false})
	// "*" makes the panel the default vhost, so it also answers on the
	// server's IP and on localhost (no DNS needed, e.g. on a LAN test box).
	// Named site hosts still match first.
	httpMaps = append(httpMaps, mapping{"hpanel", r.PanelHost + ", *"})
	httpsMaps = append(httpsMaps, mapping{"hpanel", r.PanelHost + ", *"})

	if r.WebmailOn() {
		// webmail.<panel host>: its own certificate when issued, else the
		// self-signed default.
		wh := WebmailHost(r.PanelHost)
		wc, wk := r.CertPaths(wh)
		if !(fileExists(wc) && fileExists(wk)) {
			wc, wk = r.DefaultCert, r.DefaultKey
		}
		if err := r.writeVHost(vdir, "webmail", webmailTpl, map[string]any{
			"R": r, "Cert": wc, "Key": wk,
		}, want); err != nil {
			return err
		}
		refs = append(refs, vhostRef{"webmail", r.WebmailRoot, filepath.Join(vdir, "webmail.conf"), false})
		httpMaps = append(httpMaps, mapping{"webmail", wh})
		httpsMaps = append(httpsMaps, mapping{"webmail", wh})
	}

	if r.PMAOn() {
		if err := r.writeVHost(vdir, "phpmyadmin", pmaTpl, map[string]any{"R": r}, want); err != nil {
			return err
		}
		refs = append(refs, vhostRef{"phpmyadmin", r.PMARoot, filepath.Join(vdir, "phpmyadmin.conf"), false})
	}

	for _, s := range sites {
		name := "site_" + s.Slug
		root := r.SiteRoot(cmp.Or(s.SiteDomain, s.Domain))
		cert, key := r.CertPaths(cmp.Or(s.CertDomain, s.Domain))
		if s.SSL && !(fileExists(cert) && fileExists(key)) {
			// A missing certificate would make OLS reject the vhost: serve
			// the site over HTTP until it is issued again.
			log.Printf("ols: %s: certificat lipsă, site-ul rămâne pe HTTP", s.Domain)
			s.SSL = false
		}
		tpl := siteTpl
		if s.Suspended {
			tpl = suspendedTpl
		} else if s.Redirect.To != "" {
			tpl = redirectTpl
		}
		if err := r.writeVHost(vdir, name, tpl, map[string]any{
			"R": r, "S": s, "Hide": rules.HideFiles, "Root": root, "Cert": cert, "Key": key,
			"CacheStale": pagecache.Stale, "CachePurge": pagecache.PurgePath,
		}, want); err != nil {
			return err
		}
		// Only PHP sites bring their own handler (as the site's user). In any
		// other site a .php file would run through the server-wide one, as
		// the shared user that can read every site.
		refs = append(refs, vhostRef{name, root, filepath.Join(vdir, name+".conf"), s.Kind != "php" || s.Redirect.To != ""})
		hosts := strings.Join(Hosts(s), ", ")
		httpMaps = append(httpMaps, mapping{name, hosts})
		if s.SSL {
			httpsMaps = append(httpsMaps, mapping{name, hosts})
		}

		// The service names get their own vhosts so SNI serves the site's
		// certificate for them. Until the site has one, the self-signed
		// default keeps them reachable on :443 (they always redirect to
		// HTTPS).
		pc, pk := r.DefaultCert, r.DefaultKey
		if s.SSL {
			pc, pk = cert, key
		}
		service := func(name, root string, tpl *template.Template, hosts string) error {
			if err := r.writeVHost(vdir, name, tpl, map[string]any{"R": r, "Cert": pc, "Key": pk}, want); err != nil {
				return err
			}
			refs = append(refs, vhostRef{name, root, filepath.Join(vdir, name+".conf"), false})
			httpMaps = append(httpMaps, mapping{name, hosts})
			httpsMaps = append(httpsMaps, mapping{name, hosts})
			return nil
		}
		if s.PanelAlias {
			if err := service("panel_"+s.Slug, panelRoot, panelTpl, strings.Join(PanelHosts(s), ", ")); err != nil {
				return err
			}
		}
		if r.WebmailOn() && (s.PanelAlias || s.Webmail) {
			if err := service("webmail_"+s.Slug, r.WebmailRoot, webmailTpl, WebmailHost(s.Domain)); err != nil {
				return err
			}
		}
	}

	for _, st := range sites {
		if st.Suspended && r.SuspendedDir == "" {
			return fmt.Errorf("%s: lipsește directorul paginii de suspendare", st.Domain)
		}
	}
	if err := r.WritePages(); err != nil {
		return err
	}

	var buf bytes.Buffer
	if err := mainTpl.Execute(&buf, map[string]any{
		"R": r, "Shield": rules, "HasShield": r.Shield != nil, "VHosts": refs, "HTTP": httpMaps, "HTTPS": httpsMaps,
		"Generated": time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return err
	}
	vhosts := map[string]string{}
	for name, b := range want {
		vhosts[name] = string(b)
	}
	if err := Validate(buf.String(), vhosts, filepath.Join(r.ConfDir, "vhosts")); err != nil {
		return fmt.Errorf("configurația OLS generată nu e validă, nu a fost scrisă: %w", err)
	}
	if r.WAFOn() {
		if err := r.writeWAF(sites); err != nil {
			return err
		}
	}
	for name, b := range want {
		if err := writeAtomic(filepath.Join(vdir, name), b); err != nil {
			return err
		}
	}
	if err := writeAtomic(filepath.Join(r.ConfDir, "main.conf"), buf.Bytes()); err != nil {
		return err
	}

	entries, err := os.ReadDir(vdir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if _, ok := want[e.Name()]; !ok {
			_ = os.Remove(filepath.Join(vdir, e.Name()))
		}
	}
	return nil
}

func (r *Renderer) writeVHost(_, name string, t *template.Template, data map[string]any, want map[string][]byte) error {
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return fmt.Errorf("render %s: %w", name, err)
	}
	want[name+".conf"] = buf.Bytes()
	return nil
}

// Reload asks systemd (through the path unit) for a graceful OLS restart.
func (r *Renderer) Reload() error {
	return writeAtomicMode(r.ReloadTrigger, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o640, false)
}

func writeAtomic(path string, data []byte) error { return writeAtomicMode(path, data, 0o640, true) }

func writeAtomicMode(path string, data []byte, mode os.FileMode, rename bool) error {
	if !rename {
		// The path unit watches this exact inode; write in place.
		return os.WriteFile(path, data, mode)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var funcs = template.FuncMap{"join": strings.Join, "pathRe": pathRe, "wafFile": waf.SiteFile, "wpPaths": wpPaths, "gateRules": gateRules, "trim": func(s string) string { return strings.Trim(s, "/") }}

// pathRe is a pattern for a file's URL path, relative to the served directory.
func pathRe(rel string) string { return pagecache.PathPattern("/" + rel) }

// phpIdle: a site without visits gives its memory back (about 13 MB for each
// lsphp that only waits). Extra processes stop after a minute, the last one
// four minutes later; the next request starts it again in some 30 ms.
const phpIdle = `  env                     LSAPI_MAX_IDLE=60
  env                     LSAPI_PGRP_MAX_IDLE=240`

var mainTpl = template.Must(template.New("main").Funcs(funcs).Parse(`# Generated by hpanel at {{.Generated}}. Do not edit: changes are overwritten.
{{if .HasShield}}
# The visitor's address behind Cloudflare, and the blocked ones among them.
useIpInProxyHeader        2
accessControl {
  allow                   {{.Shield.Allow}}
  deny                    {{join .Shield.Deny ", "}}
}
{{end}}{{if .R.WAFOn}}
# The web filter: loaded once for all sites, switched on by each of them.
module mod_security {
  ls_enabled              1
  modsecurity             off
  modsecurity_rules_file  {{.R.WAFDir}}/main.conf
}
# Without it PHP would start before the filter has read the whole request.
module hpanel_body {
  ls_enabled              0
}
{{end}}{{if .R.WebmailOn}}
# persistConn 0: every OLS worker keeps its own idle connections, and with few
# PHP children those would leave none free for the next request.
extprocessor hpanel_webmail_php {
  type                    lsapi
  address                 uds://tmp/lshttpd/hpanel_webmail_{{.R.WebmailKey}}.sock
  maxConns                10
  env                     PHP_LSAPI_CHILDREN=10
` + phpIdle + `
{{- if .R.PHPIniDir}}
  env                     PHP_INI_SCAN_DIR={{.R.PHPIniDir}}
{{- end}}
  initTimeout             60
  retryTimeout            0
  persistConn             0
  respBuffer              0
  autoStart               2
  path                    {{.R.PHPBinary}}
  extUser                 {{.R.WebmailUser}}
  extGroup                {{.R.WebmailUser}}
  backlog                 100
  instances               1
  umask                   077
  memSoftLimit            2047M
  memHardLimit            2047M
  procSoftLimit           400
  procHardLimit           500
}
{{end}}{{if .R.PMAOn}}
# persistConn 0: every OLS worker keeps its own idle connections, and with few
# PHP children those would leave none free for the next request.
extprocessor hpanel_pma_php {
  type                    lsapi
  address                 uds://tmp/lshttpd/hpanel_pma_{{.R.PMAKey}}.sock
  maxConns                5
  env                     PHP_LSAPI_CHILDREN=5
` + phpIdle + `
{{- if .R.PHPIniDir}}
  env                     PHP_INI_SCAN_DIR={{.R.PHPIniDir}}
{{- end}}
  initTimeout             60
  retryTimeout            0
  persistConn             0
  respBuffer              0
  autoStart               2
  path                    {{.R.PHPBinary}}
  extUser                 {{.R.PMAUser}}
  extGroup                {{.R.PMAUser}}
  backlog                 100
  instances               1
  umask                   077
  memSoftLimit            2047M
  memHardLimit            2047M
  procSoftLimit           400
  procHardLimit           500
}
{{end}}{{range .VHosts}}
virtualhost {{.Name}} {
  vhRoot                  {{.Root}}
  configFile              {{.Conf}}
  allowSymbolLink         1
  enableScript            {{if .NoScript}}0{{else}}1{{end}}
  restrained              1
}
{{end}}
{{if .R.PMAOn}}
listener hpanel_pma {
  address                 {{.R.PMAListen}}
  secure                  0
  map                     phpmyadmin *
}
{{end}}
listener hpanel_http {
  address                 *:80
  secure                  0
{{- range .HTTP}}
  map                     {{.VHost}} {{.Hosts}}
{{- end}}
}

listener hpanel_https {
  address                 *:443
  secure                  1
  keyFile                 {{.R.DefaultKey}}
  certFile                {{.R.DefaultCert}}
  sslProtocol             24
  enableSpdy              15
{{- range .HTTPS}}
  map                     {{.VHost}} {{.Hosts}}
{{- end}}
}
`))

const shieldLog = `{{if .R.ShieldLog}}
accesslog {{.R.ShieldLog}} {
  useServer               0
  logFormat               "` + ShieldLogFormat + `"
  rollingSize             20M
  keepDays                2
}
{{end}}`

const siteLogs = `errorlog $VH_ROOT/logs/{{.S.LogPrefix}}error.log {
  useServer               0
  logLevel                ERROR
  rollingSize             {{.R.LogMB}}M
}

accesslog $VH_ROOT/logs/{{.S.LogPrefix}}access.log {
  useServer               0
  rollingSize             {{.R.LogMB}}M
  keepDays                {{.R.LogDays}}
}
`

// Files that must never be public. Rewrite rules see the decoded path.
// Moved secrets leave a link in public_html. With a user per site the web
// server cannot read what it leads to; with the shared user it could, so
// their paths are refused one by one (OLS never matches the -l test).
const hideFiles = `{{if and .Hide (not .S.Cloud)}}
RewriteCond %{REQUEST_URI} !^/\.well-known/
RewriteCond %{REQUEST_URI} /\.(env|git|svn|hg|aws|ssh|docker|kube|npmrc|htpasswd|htaccess|bash_history|DS_Store) [NC]
RewriteRule ^ - [F,L]
{{- if not .S.Upstream}}
RewriteCond %{REQUEST_URI} \.(sql|sql\.gz|sql\.zip|sqlite3?|bak|old|orig|swp|save|php~)$ [NC]
RewriteRule ^ - [F,L]
{{- end}}
{{- end}}{{if and .S.Secrets (not .S.Upstream)}}
RewriteCond %{REQUEST_URI} (\.env(\.[^/]+)?|/id_(rsa|dsa|ecdsa|ed25519)|\.(p12|pfx|jks|keystore|ppk|kdbx)|\.(php|inc)(~|[._-](bak|backup|old|orig|save|swp|copy|txt|[0-9]+)))$ [NC]
RewriteCond %{REQUEST_URI} !\.env\.([cm]?[jt]s|css|html?|map)$ [NC]
RewriteRule ^ - [F,L]
{{- range .S.DenyPaths}}
RewriteCond %{REQUEST_URI} ^{{pathRe .}}$
RewriteRule ^ - [F,L]
{{- end}}
{{- end}}{{if .S.MountUpstream}}
RewriteCond %{REQUEST_URI} /((Dockerfile|Containerfile)[^/]*|[^/]+\.dockerfile|(docker-)?compose[^/]*\.ya?ml|\.dockerignore)$ [NC]
RewriteCond %{REQUEST_URI} !^{{pathRe (trim .S.MountPath)}}/
RewriteRule ^ - [F,L]
{{- end}}{{range .S.DenyDirs}}
RewriteCond %{REQUEST_URI} ^{{pathRe .}}(/|$)
RewriteRule ^ - [F,L]
{{- end}}`

// toHTTPS sends visitors to HTTPS, except those who already use it up to a
// proxy that talks HTTP with this server (Cloudflare's "Flexible" mode): they
// would be sent round forever.
const toHTTPS = `RewriteCond %{HTTPS} !on
RewriteCond %{HTTP:X-Forwarded-Proto} !^https$ [NC]
RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]`

// gateParts answer a visitor without the cookie (package gate).
const gateParts = `{{if .S.Gate}}
extprocessor hpanel_gate {
  type                    proxy
  address                 {{.R.PanelUpstream}}
  maxConns                20
  initTimeout             10
  retryTimeout            0
  respBuffer              0
}

context ` + gate.Path + ` {
  type                    proxy
  handler                 hpanel_gate
  addDefaultCharset       off
}
{{end}}`

func gateRules(s Site) string {
	if s.Cache.Rules != "" {
		return gate.Rules(s.Gate, pagecache.PurgePath)
	}
	return gate.Rules(s.Gate)
}

const acmeContext = `
context /.well-known/acme-challenge/ {
  location                {{.R.ChallengeDir}}/
  allowBrowse             1
  addDefaultCharset       off
}
`

var panelTpl = template.Must(template.New("panel").Funcs(funcs).Parse(`# hpanel: panel vhost (proxy to the panel process on loopback)
docRoot                   $VH_ROOT/html
enableGzip                1
` + shieldLog + `
extprocessor hpanel_app {
  type                    proxy
  address                 {{.R.PanelUpstream}}
  maxConns                100
  initTimeout             60
  retryTimeout            0
  respBuffer              0
}
` + acmeContext + `
context / {
  type                    proxy
  handler                 hpanel_app
  addDefaultCharset       off
}

websocket /ws/ {
  address                 {{.R.PanelUpstream}}
}

# pgAdmin has WebSockets among its ordinary requests: OLS needs both.
context /dbadmin/ {
  type                    proxy
  handler                 hpanel_app
  addDefaultCharset       off
}

websocket /dbadmin/ {
  address                 {{.R.PanelUpstream}}
}

rewrite {
  enable                  1
  rules                   <<<END_rules
RewriteCond %{HTTPS} !on
RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
  END_rules
}

vhssl {
  keyFile                 {{.Key}}
  certFile                {{.Cert}}
  certChain               1
}
`))

// wpAccess shuts WordPress's login and administration to other addresses.
// Plugins call admin-ajax.php and admin-post.php for visitors too, and themes
// may use the styles and scripts. The server compares the decoded and
// normalized path, so no other spelling goes round these. Addresses blocked
// for the whole server stay blocked.
const wpAccess = `{{if and .S.WPAllow (eq .S.Kind "php") (not .S.Redirect.To)}}{{range wpPaths .S.WPXMLRPC}}
context {{.Path}} {
  location                $DOC_ROOT{{.Path}}
  allowBrowse             1
  accessControl {
{{- if .Open}}
    allow                 ALL
{{- else}}
    allow                 {{join $.S.WPAllow ", "}}
    deny                  ALL
{{- end}}
  }
}
{{end}}{{end}}`

type wpPath struct {
	Path string
	Open bool
}

func wpPaths(xmlrpc bool) []wpPath {
	out := []wpPath{{"/wp-login.php", false}, {"/wp-admin/", false}, {"/wp-admin/admin-ajax.php", true}, {"/wp-admin/admin-post.php", true},
		{"/wp-admin/css/", true}, {"/wp-admin/js/", true}, {"/wp-admin/images/", true}}
	if xmlrpc {
		out = append(out, wpPath{"/xmlrpc.php", false})
	}
	return out
}

// notFound replaces the server's own 404. Applications (WordPress, Laravel,
// anything behind a proxy) keep answering with theirs.
const notFound = `{{if .R.SuspendedDir}}
context ` + notFoundURL + ` {
  location                {{.R.SuspendedDir}}/404.html
  allowBrowse             1
}

errorpage 404 {
  url                     ` + notFoundURL + `
}
{{end}}`

const notFoundURL = "/_hpanel-404.html"

//go:embed notfound.html
var notFoundPage string

var siteTpl = template.Must(template.New("site").Funcs(funcs).Parse(`# hpanel: {{.S.Domain}}
docRoot                   $VH_ROOT/{{or .S.DocRoot "public_html"}}
enableGzip                1

` + siteLogs + shieldLog + `
{{if .S.Upstream}}
extprocessor app_{{.S.Slug}} {
  type                    proxy
  address                 {{.S.Upstream}}
  maxConns                100
  initTimeout             60
  retryTimeout            0
  respBuffer              0
}

context / {
  type                    proxy
  handler                 app_{{.S.Slug}}
  addDefaultCharset       off
}

websocket / {
  address                 {{.S.Upstream}}
}
{{if .S.StaticDir}}
context /static/ {
  location                $VH_ROOT/app/{{.S.StaticDir}}/
  allowBrowse             1
  addDefaultCharset       off
}
{{end}}{{if .S.MediaDir}}
context /media/ {
  location                $VH_ROOT/app/{{.S.MediaDir}}/
  allowBrowse             1
  addDefaultCharset       off
}
{{end}}{{else}}
index {
  useServer               0
  indexFiles              {{if eq .S.Kind "php"}}index.php, {{end}}index.html
}
{{end}}` + notFound + `{{if .S.MountUpstream}}
extprocessor mount_{{.S.Slug}} {
  type                    proxy
  address                 {{.S.MountUpstream}}
  maxConns                100
  initTimeout             60
  retryTimeout            0
  respBuffer              0
}

context {{.S.MountPath}} {
  type                    proxy
  handler                 mount_{{.S.Slug}}
  addDefaultCharset       off
}

websocket {{.S.MountPath}} {
  address                 {{.S.MountUpstream}}
}
{{end}}
{{if eq .S.Kind "php"}}
# persistConn 0: every OLS worker keeps its own idle connections, and with few
# PHP children those would leave none free for the next request.
extprocessor lsphp_{{.S.Slug}} {
  type                    lsapi
  address                 uds://tmp/lshttpd/lsphp_{{.S.Slug}}_{{.S.PHPKey}}.sock
  maxConns                10
  env                     PHP_LSAPI_CHILDREN=10
` + phpIdle + `
{{- if .S.PHPIniDir}}
  env                     PHP_INI_SCAN_DIR={{.S.PHPIniDir}}
{{- end}}
  initTimeout             60
  retryTimeout            0
  persistConn             0
  respBuffer              0
  autoStart               2
  path                    {{if .S.PHPBinary}}{{.S.PHPBinary}}{{else}}{{.R.PHPBinary}}{{end}}
{{- if .S.User}}
  extUser                 {{.S.User}}
  extGroup                {{.S.User}}
{{- end}}
  backlog                 100
  instances               1
  umask                   002
  memSoftLimit            2047M
  memHardLimit            2047M
  procSoftLimit           400
  procHardLimit           500
}

scripthandler {
  add                     lsapi:lsphp_{{.S.Slug}} php
}

phpIniOverride {
{{- if .S.Cache.Prepend}}
php_admin_value open_basedir "{{.Root}}/:/tmp/:{{.S.Cache.PrependDir}}"
php_admin_value auto_prepend_file "{{.S.Cache.Prepend}}"
{{- else}}
php_admin_value open_basedir "{{.Root}}/:/tmp/"
{{- end}}
php_admin_value upload_tmp_dir "{{.Root}}/tmp"
php_admin_value session.save_path "{{.Root}}/tmp"
php_admin_value sys_temp_dir "{{.Root}}/tmp"
php_admin_value sendmail_path "/usr/sbin/sendmail -t -i"
php_admin_flag mail.add_x_header on
php_value error_log "{{.Root}}/logs/php-error.log"
{{- if .S.DisableFunctions}}
php_admin_value disable_functions "{{.S.DisableFunctions}}"
{{- end}}
}
{{if .S.Cache.Store}}
module cache {
  ls_enabled              1
  storagePath             {{.S.Cache.Store}}
  enableCache             0
  checkPublicCache        1
  enablePrivateCache      0
  checkPrivateCache       0
  qsCache                 0
  reqCookieCache          1
  respCookieCache         0
  ignoreReqCacheCtrl      1
  ignoreRespCacheCtrl     0
  maxStaleAge             {{.CacheStale}}
}
{{end}}{{if .S.Cache.Rules}}
extprocessor hpanel_cache {
  type                    proxy
  address                 {{.R.PanelUpstream}}
  maxConns                5
  initTimeout             10
  retryTimeout            0
  respBuffer              0
}

context {{.CachePurge}} {
  type                    proxy
  handler                 hpanel_cache
  addDefaultCharset       off
}
{{end}}{{end}}{{if and .S.WAFRules .R.WAFOn}}
module mod_security {
  ls_enabled              1
  modsecurity             on
  modsecurity_rules_file  {{.R.WAFDir}}/{{wafFile .S.WAFKey}}
}
module hpanel_body {
  ls_enabled              1
}
{{end}}` + gateParts + wpAccess + acmeContext + `
rewrite {
  enable                  1
  autoLoadHtaccess        {{if .S.NoHtaccess}}0{{else}}1{{end}}
{{- if or .S.SSL .S.MountUpstream (and .Hide (not .S.Cloud)) .S.DenyDirs .S.Gate .S.BotRules .S.Cache.Rules (and .S.Secrets (not .S.Upstream))}}
  rules                   <<<END_rules{{if .S.Gate}}
{{gateRules .S}}{{end}}{{if .S.BotRules}}
{{.S.BotRules}}{{end}}{{if .S.Cache.Rules}}
{{.S.Cache.Rules}}{{end}}` + hideFiles + `
{{- if .S.SSL}}
` + toHTTPS + `
{{- end}}
  END_rules
{{- end}}
}
{{if .S.SSL}}
vhssl {
  keyFile                 {{.Key}}
  certFile                {{.Cert}}
  certChain               1
}
{{end}}`))

var webmailTpl = template.Must(template.New("webmail").Funcs(funcs).Parse(`# hpanel: webmail (SnappyMail, PHP as {{.R.WebmailUser}})
docRoot                   $VH_ROOT/snappymail
enableGzip                1
` + shieldLog + `
index {
  useServer               0
  indexFiles              index.php
}

scripthandler {
  add                     lsapi:hpanel_webmail_php php
}

# The version is in the path, so browsers may keep these files.
context /snappymail/ {
  location                $DOC_ROOT/snappymail/
  allowBrowse             1
  enableExpires           1
  expiresDefault          A31536000
  extraHeaders            <<<END_extraHeaders
Service-Worker-Allowed: /
X-Content-Type-Options: nosniff
  END_extraHeaders
  addDefaultCharset       off
}

phpIniOverride {
php_admin_value open_basedir "{{.R.WebmailRoot}}/:{{.R.WebmailData}}/"
php_admin_value upload_tmp_dir "{{.R.WebmailData}}/temp"
php_admin_value sys_temp_dir "{{.R.WebmailData}}/temp"
php_admin_value session.save_path "{{.R.WebmailData}}/temp"
php_admin_value upload_max_filesize "25M"
php_admin_value post_max_size "30M"
php_admin_value memory_limit "256M"
php_admin_value disable_functions "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,mail"
php_admin_flag display_errors off
php_admin_flag expose_php off
}
` + acmeContext + `
rewrite {
  enable                  1
  rules                   <<<END_rules
` + toHTTPS + `
# Only the entry page, the panel's "Deschide" and the static files: the rest
# is its code.
RewriteCond %{REQUEST_URI} !^/(index\.php|hpanel-open\.php)?$
RewriteCond %{REQUEST_URI} !^/snappymail/v/[0-9.]+/(static|themes)/[^.%][^%]*$
RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
RewriteRule ^ - [R=404,L]
RewriteCond %{REQUEST_URI} /\.\.
RewriteRule ^ - [R=404,L]
  END_rules
}

vhssl {
  keyFile                 {{.Key}}
  certFile                {{.Cert}}
  certChain               1
}
`))

var pmaTpl = template.Must(template.New("pma").Funcs(funcs).Parse(`# hpanel: phpMyAdmin (PHP as {{.R.PMAUser}}), only for the panel's proxy
docRoot                   $VH_ROOT/phpmyadmin
enableGzip                0

index {
  useServer               0
  indexFiles              index.php
}

scripthandler {
  add                     lsapi:hpanel_pma_php php
}

phpIniOverride {
php_admin_value open_basedir "{{.R.PMARoot}}/:{{.R.PMAData}}/"
php_admin_value upload_tmp_dir "{{.R.PMAData}}/tmp"
php_admin_value sys_temp_dir "{{.R.PMAData}}/tmp"
php_admin_value session.save_path "{{.R.PMAData}}/sessions"
php_admin_value upload_max_filesize "512M"
php_admin_value post_max_size "520M"
php_admin_value memory_limit "512M"
php_admin_value max_execution_time "600"
php_admin_value disable_functions "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,mail"
php_admin_flag display_errors off
php_admin_flag expose_php off
}
`))

var suspendedTpl = template.Must(template.New("suspended").Funcs(funcs).Parse(`# hpanel: {{.S.Domain}} (suspendat)
docRoot                   {{.R.SuspendedDir}}
enableGzip                1

index {
  useServer               0
  indexFiles              index.html
}

errorpage 503 {
  url                     /index.html
}
` + shieldLog + acmeContext + `
rewrite {
  enable                  1
  autoLoadHtaccess        0
  rules                   <<<END_rules
{{- if .S.SSL}}
` + toHTTPS + `
{{- end}}
RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
RewriteCond %{REQUEST_URI} !^/index\.html$
RewriteRule ^ - [R=503,L]
  END_rules
}
{{if .S.SSL}}
vhssl {
  keyFile                 {{.Key}}
  certFile                {{.Cert}}
  certChain               1
}
{{end}}`))

// redirectTpl answers with the redirect before anything of the site runs. It
// does not go through HTTPS first: one redirect less.
var redirectTpl = template.Must(template.New("redirect").Funcs(funcs).Parse(`# hpanel: {{.S.Domain}} (redirecționat)
docRoot                   $VH_ROOT/{{or .S.DocRoot "public_html"}}
enableGzip                1

` + siteLogs + shieldLog + acmeContext + `
rewrite {
  enable                  1
  autoLoadHtaccess        0
  rules                   <<<END_rules
{{.S.RedirectRules}}
  END_rules
}
{{if .S.SSL}}
vhssl {
  keyFile                 {{.Key}}
  certFile                {{.Cert}}
  certChain               1
}
{{end}}`))

// SuspendedPage is served for every URL of a suspended site.
const SuspendedPage = `<!doctype html>
<html lang="ro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Site suspendat temporar</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7fb;--card:#fff;--text:#0f172a;--mute:#64748b;--line:#e2e8f0;--accent:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#0b1120;--card:#111827;--text:#e5e7eb;--mute:#94a3b8;--line:#1f2937;--accent:#60a5fa}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--text);
font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif}
main{max-width:520px;width:100%;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:40px 36px;text-align:center;
box-shadow:0 10px 30px rgba(15,23,42,.08)}
.icon{width:64px;height:64px;margin:0 auto 20px;border-radius:50%;display:grid;place-items:center;background:color-mix(in srgb,var(--accent) 12%,transparent);color:var(--accent)}
h1{font-size:1.5rem;margin:0 0 8px;letter-spacing:-.01em}
p{margin:0 0 6px;color:var(--mute)}
.host{margin-top:22px;padding-top:18px;border-top:1px solid var(--line);font-size:.875rem;color:var(--mute)}
</style>
</head>
<body>
<main>
<div class="icon" aria-hidden="true"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="10" y1="15" x2="10" y2="9"/><line x1="14" y1="15" x2="14" y2="9"/></svg></div>
<h1>Site suspendat temporar</h1>
<p>Acest site nu este disponibil în acest moment.</p>
<p>Vă rugăm să reveniți puțin mai târziu.</p>
<div class="host" id="h"></div>
</main>
<script>document.getElementById("h").textContent=location.hostname</script>
</body>
</html>
`

// WritePages makes sure the pages shared by all sites are in place.
func (r *Renderer) WritePages() error {
	if r.SuspendedDir == "" {
		return nil
	}
	if err := os.MkdirAll(r.SuspendedDir, 0o750); err != nil {
		return err
	}
	for name, page := range map[string]string{"index.html": SuspendedPage, "404.html": notFoundPage} {
		p := filepath.Join(r.SuspendedDir, name)
		if b, err := os.ReadFile(p); err == nil && string(b) == page {
			continue
		}
		if err := writeAtomic(p, []byte(page)); err != nil {
			return err
		}
	}
	return nil
}
