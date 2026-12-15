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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"
)

// Site is everything the templates need to know about one site.
type Site struct {
	Domain     string
	Slug       string
	Kind       string // "php", "static", "proxy", "node", "docker"
	PanelAlias bool
	SSL        bool
	// Upstream is host:port for proxied kinds (proxy/node/docker).
	Upstream string
	// Wildcard maps *.<domain> to the site too (exact hosts, such as the
	// panel aliases, still match first).
	Wildcard bool
	// PHPBinary overrides Renderer.PHPBinary (per-site PHP version).
	PHPBinary string
	// DisableFunctions is a validated comma list for disable_functions.
	DisableFunctions string
}

// PHPKey changes with the site's PHP binary and settings. It is part of the
// LSAPI socket name: detached lsphp processes survive a graceful OLS
// restart, so a new socket makes OLS start a fresh process with the new
// version and php.ini values (the old one exits when idle).
func (s Site) PHPKey() string {
	h := sha256.Sum256([]byte(s.PHPBinary + "\x00" + s.DisableFunctions))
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
	DefaultCert   string
	DefaultKey    string
	ReloadTrigger string

	// Webmail (Roundcube). Empty WebmailRoot = not installed. Its PHP runs
	// as WebmailUser through a server-level extprocessor, so site PHP
	// (hpsites) cannot read its config or data.
	WebmailRoot string
	WebmailData string
	WebmailUser string
}

// WebmailOn reports whether Roundcube is installed.
func (r *Renderer) WebmailOn() bool { return r.WebmailRoot != "" && r.WebmailUser != "" }

// WebmailHost is the webmail hostname of a domain (webmail.<domain>).
func WebmailHost(domain string) string { return "webmail." + domain }

// WebmailKey changes with the PHP binary, so a new socket makes OLS start a
// fresh lsphp after an upgrade (see Site.PHPKey).
func (r *Renderer) WebmailKey() string {
	h := sha256.Sum256([]byte(r.PHPBinary + "\x00" + r.WebmailUser))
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
	h := []string{s.Domain, "www." + s.Domain}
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
	refs = append(refs, vhostRef{"hpanel", panelRoot, filepath.Join(vdir, "hpanel.conf")})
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
		refs = append(refs, vhostRef{"webmail", r.WebmailRoot, filepath.Join(vdir, "webmail.conf")})
		httpMaps = append(httpMaps, mapping{"webmail", wh})
		httpsMaps = append(httpsMaps, mapping{"webmail", wh})
	}

	for _, s := range sites {
		name := "site_" + s.Slug
		cert, key := r.CertPaths(s.Domain)
		if s.SSL && !(fileExists(cert) && fileExists(key)) {
			// A missing certificate would make OLS reject the vhost: serve
			// the site over HTTP until it is issued again.
			log.Printf("ols: %s: certificat lipsă, site-ul rămâne pe HTTP", s.Domain)
			s.SSL = false
		}
		if err := r.writeVHost(vdir, name, siteTpl, map[string]any{
			"R": r, "S": s, "Root": r.SiteRoot(s.Domain), "Cert": cert, "Key": key,
		}, want); err != nil {
			return err
		}
		refs = append(refs, vhostRef{name, r.SiteRoot(s.Domain), filepath.Join(vdir, name+".conf")})
		hosts := strings.Join(Hosts(s), ", ")
		httpMaps = append(httpMaps, mapping{name, hosts})
		if s.SSL {
			httpsMaps = append(httpsMaps, mapping{name, hosts})
		}

		if s.PanelAlias {
			pname := "panel_" + s.Slug
			// The alias gets its own vhost so SNI serves the site's
			// certificate for panel.<domain>. Until the site has one, the
			// self-signed default keeps the panel reachable on :443 (the
			// panel always redirects to HTTPS).
			pc, pk := r.DefaultCert, r.DefaultKey
			if s.SSL {
				pc, pk = cert, key
			}
			if err := r.writeVHost(vdir, pname, panelTpl, map[string]any{
				"R": r, "Cert": pc, "Key": pk,
			}, want); err != nil {
				return err
			}
			refs = append(refs, vhostRef{pname, panelRoot, filepath.Join(vdir, pname+".conf")})
			ph := strings.Join(PanelHosts(s), ", ")
			httpMaps = append(httpMaps, mapping{pname, ph})
			httpsMaps = append(httpsMaps, mapping{pname, ph})

			if r.WebmailOn() {
				// webmail.<domain>, with the site's certificate (issued
				// with the panel aliases) like panel.<domain>.
				wname := "webmail_" + s.Slug
				if err := r.writeVHost(vdir, wname, webmailTpl, map[string]any{
					"R": r, "Cert": pc, "Key": pk,
				}, want); err != nil {
					return err
				}
				refs = append(refs, vhostRef{wname, r.WebmailRoot, filepath.Join(vdir, wname+".conf")})
				httpMaps = append(httpMaps, mapping{wname, WebmailHost(s.Domain)})
				httpsMaps = append(httpsMaps, mapping{wname, WebmailHost(s.Domain)})
			}
		}
	}

	var buf bytes.Buffer
	if err := mainTpl.Execute(&buf, map[string]any{
		"R": r, "VHosts": refs, "HTTP": httpMaps, "HTTPS": httpsMaps,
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

var funcs = template.FuncMap{"join": strings.Join}

var mainTpl = template.Must(template.New("main").Funcs(funcs).Parse(`# Generated by hpanel at {{.Generated}}. Do not edit: changes are overwritten.
{{if .R.WebmailOn}}
extprocessor hpanel_webmail_php {
  type                    lsapi
  address                 uds://tmp/lshttpd/hpanel_webmail_{{.R.WebmailKey}}.sock
  maxConns                10
  env                     PHP_LSAPI_CHILDREN=10
  env                     LSAPI_AVOID_FORK=200M
  initTimeout             60
  retryTimeout            0
  persistConn             1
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
{{end}}{{range .VHosts}}
virtualhost {{.Name}} {
  vhRoot                  {{.Root}}
  configFile              {{.Conf}}
  allowSymbolLink         1
  enableScript            1
  restrained              1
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

var siteTpl = template.Must(template.New("site").Funcs(funcs).Parse(`# hpanel: {{.S.Domain}}
docRoot                   $VH_ROOT/public_html
enableGzip                1

errorlog $VH_ROOT/logs/error.log {
  useServer               0
  logLevel                ERROR
  rollingSize             10M
}

accesslog $VH_ROOT/logs/access.log {
  useServer               0
  rollingSize             10M
  keepDays                30
}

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
{{else}}
index {
  useServer               0
  indexFiles              {{if eq .S.Kind "php"}}index.php, {{end}}index.html
}
{{end}}
{{if eq .S.Kind "php"}}
extprocessor lsphp_{{.S.Slug}} {
  type                    lsapi
  address                 uds://tmp/lshttpd/lsphp_{{.S.Slug}}_{{.S.PHPKey}}.sock
  maxConns                10
  env                     PHP_LSAPI_CHILDREN=10
  env                     LSAPI_AVOID_FORK=200M
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
  autoStart               2
  path                    {{if .S.PHPBinary}}{{.S.PHPBinary}}{{else}}{{.R.PHPBinary}}{{end}}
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
php_admin_value open_basedir "{{.Root}}/:/tmp/"
php_admin_value upload_tmp_dir "{{.Root}}/tmp"
php_admin_value session.save_path "{{.Root}}/tmp"
php_admin_value sys_temp_dir "{{.Root}}/tmp"
php_admin_value sendmail_path "/usr/sbin/sendmail -t -i"
{{- if .S.DisableFunctions}}
php_admin_value disable_functions "{{.S.DisableFunctions}}"
{{- end}}
}
{{end}}` + acmeContext + `
rewrite {
  enable                  1
  autoLoadHtaccess        1
{{- if .S.SSL}}
  rules                   <<<END_rules
RewriteCond %{HTTPS} !on
RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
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

var webmailTpl = template.Must(template.New("webmail").Funcs(funcs).Parse(`# hpanel: webmail (Roundcube, PHP as {{.R.WebmailUser}})
docRoot                   $VH_ROOT/roundcube/public_html
enableGzip                1

index {
  useServer               0
  indexFiles              index.php
}

scripthandler {
  add                     lsapi:hpanel_webmail_php php
}

phpIniOverride {
php_admin_value upload_tmp_dir "{{.R.WebmailData}}/temp"
php_admin_value sys_temp_dir "{{.R.WebmailData}}/temp"
php_admin_value session.save_path "{{.R.WebmailData}}/temp"
php_admin_value upload_max_filesize "25M"
php_admin_value post_max_size "30M"
php_admin_value memory_limit "256M"
php_admin_flag expose_php off
}
` + acmeContext + `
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
