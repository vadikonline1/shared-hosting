package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/vadikonline1/shared-hosting/internal/cms"
	"github.com/vadikonline1/shared-hosting/internal/pagecache"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/captcha"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/firewall"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func urlq(s string) string {
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return url.QueryEscape(s)
}

// --- login ---

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.renderLogin(w, r, "")
}

// renderLogin shows the login form, with the captcha widget when enabled
// (the CSP then also allows the provider's script and frame).
func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, errMsg string) {
	c := s.captcha()
	if c.On() {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' "+c.CSP()+
			"; frame-src "+c.CSP()+"; connect-src 'self' "+c.CSP()+"; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	}
	if errMsg != "" {
		w.WriteHeader(http.StatusUnauthorized)
	}
	s.render(w, r, "login", "Autentificare", map[string]any{"Captcha": c}, "", errMsg)
}

const pendingCookie = "hpanel_2fa"

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if c := s.captcha(); c.On() {
		if err := c.Verify(r.Context(), r.FormValue(c.ResponseField()), clientIP(r)); err != nil {
			s.renderLogin(w, r, err.Error())
			return
		}
	}
	token, pending, err := s.Auth.Login(clientIP(r), r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		s.renderLogin(w, r, err.Error())
		return
	}
	if pending != "" {
		http.SetCookie(w, &http.Cookie{
			Name: pendingCookie, Value: pending, Path: "/login", HttpOnly: true,
			Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: 300,
		})
		s.render(w, r, "login2fa", "Cod de verificare", nil, "", "")
		return
	}
	s.startSession(w, r, token)
}

func (s *Server) login2FA(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(pendingCookie)
	if c == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	token, err := s.Auth.CompleteTOTP(clientIP(r), c.Value, r.FormValue("code"))
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login2fa", "Cod de verificare", nil, "", err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: pendingCookie, Value: "", Path: "/login", MaxAge: -1})
	s.startSession(w, r, token)
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: auth.CookieName, Value: token, Path: "/", HttpOnly: true,
		Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionTTL.Seconds()),
	})
	if u, _, ok := s.Auth.Session(token); ok && s.accessOf(r, u, token).Level != accessFull {
		s.Store.AddAudit(u.Name, clientIP(r), "autentificare de pe un IP neconfirmat")
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, _ := r.Cookie(auth.CookieName); c != nil {
		s.Auth.Logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: auth.CookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- sites ---

// appSource: a Docker, Python or Rust site with a repository URL comes from Git.
func appSource(r *http.Request) string {
	if k := r.FormValue("kind"); (k == "docker" || k == "python" || k == "rust") && strings.TrimSpace(r.FormValue("git_url")) != "" {
		return "git"
	}
	return ""
}

// cmsField: the platform is only read for the CMS kind.
func cmsField(r *http.Request) string {
	if r.FormValue("kind") != "cms" {
		return ""
	}
	return r.FormValue("cms")
}

func pythonOpts(r *http.Request) sites.PythonOpts {
	workers, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("py_workers")))
	sample := r.FormValue("py_sample")
	if r.FormValue("kind") == "rust" {
		sample = r.FormValue("rs_sample")
	}
	return sites.PythonOpts{
		Version: r.FormValue("py_version"), Mode: r.FormValue("py_mode"), Target: r.FormValue("py_target"),
		Command: r.FormValue("cmd"), Env: r.FormValue("env"), PostInstall: r.FormValue("py_post"),
		StaticDir: r.FormValue("py_static"), MediaDir: r.FormValue("py_media"), Workers: workers,
		Sample: sample,
	}
}

// createOpts reads the form of a new site or application.
func createOpts(r *http.Request) sites.CreateOpts {
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("container_port")))
	return sites.CreateOpts{
		Domain: r.FormValue("domain"), Kind: r.FormValue("kind"), PanelAlias: r.FormValue("panel_alias") == "1",
		Upstream: r.FormValue("upstream"), NodeVersion: r.FormValue("node_version"), Image: r.FormValue("image"),
		Cmd: r.FormValue("cmd"), ContainerPort: port, Env: r.FormValue("env"), MountPath: r.FormValue("mount_path"),
		Cloudflare: r.FormValue("cloudflare") == "1", CFProxied: r.FormValue("cf_proxied") == "1",
		AppSource: appSource(r), GitURL: r.FormValue("git_url"), GitBranch: r.FormValue("git_branch"),
		GitToken: r.FormValue("git_token"), WebService: r.FormValue("web_service"),
		Python: pythonOpts(r),
		CMS:    cmsField(r), CMSAdmin: cms.Admin{Title: r.FormValue("wp_title"), User: r.FormValue("wp_user"),
			Password: r.FormValue("wp_password"), Email: r.FormValue("wp_email")},
	}
}

// appPage is where a new application shows its installation or is set up.
func appPage(site *store.Site, kind string) string {
	to := fmt.Sprintf("/sites/%d", site.ID)
	if kind == "laravel" {
		to += "/laravel"
	}
	if sites.IsCloud(site) {
		to += "/opencloud"
	}
	return to
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	opts := createOpts(r)
	// The first start of an app downloads its image.
	s.long(w, r, "/sites", "Site nou "+strings.TrimSpace(opts.Domain), 0, func(ctx context.Context) longDone {
		site, err := s.Sites.Create(ctx, opts)
		if err != nil && site == nil {
			return longDone{"/", "", err}
		}
		return longDone{appPage(site, opts.Kind), "Site creat: " + site.Domain, err}
	})
}

// pickedHost is the domain chosen in the menus of a site's header: its state,
// or nil for all of them.
func (s *Server) pickedHost(r *http.Request, site *store.Site) (*sites.HostState, error) {
	v := r.FormValue("host")
	if v == "" {
		return nil, nil
	}
	list, err := s.Sites.HostStates(site.ID)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if strconv.FormatInt(list[i].ID, 10) == v {
			return &list[i], nil
		}
	}
	return nil, errors.New("domeniul nu mai e în acest site")
}

func (s *Server) siteSuspend(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	on, name := r.FormValue("on") == "1", site.Domain
	h, err := s.pickedHost(r, site)
	switch {
	case err != nil:
	case h != nil:
		name = h.Host
		err = s.Sites.SuspendHost(r.Context(), site.ID, h.ID, on)
	default:
		if list, _ := s.Store.SiteHosts(site.ID); len(list) > 0 {
			name += " cu toate subdomeniile lui"
		}
		err = s.Sites.Suspend(r.Context(), site.ID, on)
	}
	msg := name + " a pornit din nou"
	if on {
		msg = name + " e oprit: vizitatorii văd pagina „suspendat temporar”"
	}
	back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, msg)
}

func (s *Server) siteRestart(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	name := site.Domain
	h, err := s.pickedHost(r, site)
	switch {
	case err != nil:
	case h != nil:
		name = h.Host
		err = s.Sites.RestartHost(r.Context(), site.ID, h.ID)
	default:
		err = s.Sites.Restart(r.Context(), site.ID)
	}
	back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, name+" a fost repornit")
}

func (s *Server) siteWildcard(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	on := r.FormValue("on") == "1"
	err := s.Sites.SetWildcard(issueCtx(r), site.ID, on)
	msg := "Subdomeniile wildcard au fost oprite"
	if on {
		msg = "Subdomeniile wildcard (*." + site.Domain + ") sunt active"
	}
	back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, msg)
}

func (s *Server) site(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	dbs, err := s.Store.Databases(site.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	state, stateErr := s.Sites.AppState(r.Context(), site)
	jobs, _ := s.Store.CronJobs(site.ID)
	sftpUsers, _ := s.Store.SFTPUsers(site.ID)
	data := map[string]any{
		"Cron": jobs, "SFTP": sftpUsers, "SFTPListen": s.SFTPListen, "PanelHost": s.PanelHost,
		"TempDurations": sites.TempSFTPDurations, "FirewallOn": s.FirewallRules != "", "MyIP": clientIP(r),
		"Site": site, "DBs": dbs, "Root": s.Sites.OLS.SiteRoot(site.Domain),
		"State": state, "StateErr": stateErr, "CFReady": s.Store.Setting(sites.SettingCFToken) != "",
		"PHPVersions": s.Sites.PHPVersions(), "DisableHardened": sites.DisableFunctionsHardened,
	}
	if site.Kind == "php" {
		data["PHPView"], data["PHPAction"] = s.Sites.PHPSiteView(site), fmt.Sprintf("/sites/%d/php", site.ID)
		data["Cache"], data["CacheTTLs"] = s.Sites.PageCacheView(site), pagecache.TTLs
	}
	data["Cert"] = s.Sites.SiteCert(site)
	data["SSLAuto"] = s.Sites.SSLAuto()
	s.botData(site, data)
	s.wafData(site, data)
	h := s.hostView(r, site, s.askedHost(r, site))
	data["H"] = h
	s.hostsData(site, data)
	s.dockerData(r, site, data)
	s.pythonData(site, data)
	s.keysData(site, data)
	s.mailData(site, data)
	s.outmailData(site, data)
	if b, err := s.Store.ActiveVulnBlock(site.ID); err == nil {
		data["VulnBlock"] = b
	}
	data["MalwareOn"] = s.Sites.MalwareOn()
	data["MalwareOpen"] = s.Store.OpenMalwareCount(site.ID)
	s.gitData(r, site, data)
	s.dnsData(r, site, data)
	s.secretsData(site, data)
	s.onlyHost(h, data)
	data["PGOn"] = s.Sites.PG != nil
	data["DBAdmin"] = s.DBAdmin
	if len(dbs) > 0 {
		data["DBFiles"] = s.Sites.FindDBFiles(site)
	}
	s.render(w, r, "site", site.Domain, data, "", "")
}

func (s *Server) appAction(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	action := r.PathValue("action")
	if site.IsNative() {
		err := s.Sites.PythonAction(site.ID, action)
		back(w, r, fmt.Sprintf("/sites/%d#app", site.ID), err, appDone(site, action))
		return
	}
	to := fmt.Sprintf("/sites/%d#app", site.ID)
	if r.FormValue("from") == "opencloud" {
		to = fmt.Sprintf("/sites/%d/opencloud", site.ID)
	}
	s.long(w, r, to, "Aplicația "+site.Domain, site.ID, func(ctx context.Context) longDone {
		return longDone{to, "Aplicație: " + action + " efectuat", s.Sites.AppAction(ctx, site.ID, action)}
	})
}

func (s *Server) appUpdate(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	if site.IsNative() {
		err := s.Sites.UpdatePython(site.ID, pythonOpts(r))
		back(w, r, fmt.Sprintf("/sites/%d#app", site.ID), err, appSaved(site))
		return
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("container_port")))
	up := sites.AppUpdate{
		Upstream: r.FormValue("upstream"), Image: r.FormValue("image"), Cmd: r.FormValue("cmd"),
		Env: r.FormValue("env"), MountPath: r.FormValue("mount_path"), ContainerPort: port,
	}
	to := fmt.Sprintf("/sites/%d#app", site.ID)
	s.long(w, r, to, "Aplicația "+site.Domain, site.ID, func(ctx context.Context) longDone {
		return longDone{to, "Setări salvate și aplicate", s.Sites.UpdateApp(ctx, site.ID, up)}
	})
}

func (s *Server) siteDNS(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	err := s.Sites.SyncDNS(r.Context(), site.ID, r.FormValue("cf_proxied") == "1")
	back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, "Panelul și Cloudflare sunt sincronizate")
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	tok := s.Store.Setting(sites.SettingCFToken)
	masked := ""
	if len(tok) > 8 {
		masked = tok[:4] + strings.Repeat("•", 8) + tok[len(tok)-4:]
	}
	st := s.Store.Setting
	system, systemOn := s.OS.ReadState()
	hostMail, err := s.Sites.HostMailRecords()
	if err != nil {
		log.Printf("DNS e-mail: %v", err)
	}
	logMB, logDays := s.Sites.LogPolicy()
	s.render(w, r, "settings", "Setări", map[string]any{
		"Uninstall": s.Uninstall.Available(), "SystemOn": systemOn, "System": system, "SystemSet": s.OS.Load(), "Hours": hours,
		"CFToken": masked, "CFSync": s.Sites.CFSyncOn(), "CFProtect": s.Sites.CFProtect(), "CFPerms": sites.CFPermissions, "CFTokenURL": sites.CFTokenURL, "PublicIP": s.Sites.PublicIP(), "AppsEnabled": s.Sites.Apps != nil,
		"Captcha": s.captcha(), "CaptchaProvider": st("captcha_provider"),
		"TSSite": st("turnstile_site_key"), "TSSecret": st("turnstile_secret") != "",
		"RCSite": st("recaptcha_site_key"), "RCSecret": st("recaptcha_secret") != "",
		"Updates": s.UpdateTrigger != "", "Update": s.updateStatus(),
		"TGOn": st(SettingTGToken) != "" && st(SettingTGChat) != "", "TGToken": mask(st(SettingTGToken)), "TGChat": st(SettingTGChat), "TGTopic": st(SettingTGTopic),
		"HostMail": hostMail, "Daily": st(SettingNotifyDaily) != "off",
		"LogMB": logMB, "LogDays": logDays, "LogMBs": sites.LogMBs, "LogDayList": sites.LogDays,
		"SSLCA": s.Sites.SSLOrder(), "SSLEmail": s.Sites.SSLEmail(), "SSLAuto": s.Sites.SSLAuto(), "Certs": s.Sites.Certs(),
		"PHPView": s.Sites.PHPDefaultsView(), "PHPAction": "/settings/php", "CacheReady": s.Sites.PageCacheReady(), "CacheWP": s.Store.Setting(sites.SettingPageCacheWP) != "off", "PHP": s.PHP,
		"DNSOn": s.Sites.LocalDNSOn(), "Nameservers": strings.Join(s.Sites.Nameservers(), ", "),
	}, "", "")
}

func (s *Server) updateStatus() map[string]string { return firewall.ReadStatus(s.UpdateStatus) }

// checkUpdate asks systemd (hpanel-update.path) for an update check. The
// panel only touches a file: what runs as root is fixed.
func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	var err error
	if s.UpdateTrigger == "" {
		err = fmt.Errorf("actualizarea automată nu e configurată")
	} else {
		err = os.WriteFile(s.UpdateTrigger, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o640)
	}
	back(w, r, "/settings#updates", err, "Verificare pornită: dacă există o versiune nouă în main, se instalează în câteva minute")
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	var err error
	switch r.FormValue("section") {
	case "cloudflare":
		tok := strings.TrimSpace(r.FormValue("cf_token"))
		if r.FormValue("remove") == "1" {
			tok = ""
		}
		err = s.Sites.SaveCloudflareToken(r.Context(), tok)
	case "ip":
		ip := strings.TrimSpace(r.FormValue("public_ip"))
		if ip != "" && net.ParseIP(ip) == nil {
			err = fmt.Errorf("IP invalid")
		} else {
			err = s.Store.SetSetting(sites.SettingPublicIP, ip)
		}
		if err == nil {
			err = s.Sites.SyncLocalDNS() // and Cloudflare, soon after
		}
	case "cfsync":
		v := "off"
		if r.FormValue("cf_sync") == "1" {
			v = ""
		}
		if err = s.Store.SetSetting(sites.SettingCFSync, v); err == nil {
			s.Sites.KickCF()
		}
	case "ssl":
		err = s.Sites.SaveSSLSettings(r.FormValue("ssl_ca"), r.FormValue("ssl_email"), r.FormValue("ssl_auto") == "1")
	case "logs":
		mb, _ := strconv.Atoi(r.FormValue("logs_mb"))
		days, _ := strconv.Atoi(r.FormValue("logs_days"))
		err = s.Sites.SetLogPolicy(mb, days)
	case "nameservers":
		err = s.Sites.SetNameservers(r.FormValue("nameservers"))
	case "captcha":
		err = s.saveCaptcha(r)
	case "telegram":
		var sent bool
		if sent, err = s.saveTelegram(r); err == nil && sent {
			back(w, r, "/settings#notify", nil, "Setări salvate; mesajul de test a fost trimis pe Telegram")
			return
		}
	default:
		err = fmt.Errorf("secțiune necunoscută")
	}
	tab := map[string]string{"cloudflare": "#cloudflare", "cfsync": "#cloudflare", "ip": "#network", "nameservers": "#network", "ssl": "#ssl", "logs": "#logs", "captcha": "#captcha", "telegram": "#notify"}[r.FormValue("section")]
	back(w, r, "/settings"+tab, err, "Setări salvate")
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	if r.FormValue("confirm") != site.Domain {
		back(w, r, fmt.Sprintf("/sites/%d#danger", site.ID), fmt.Errorf("scrie exact %s pentru confirmare", site.Domain), "")
		return
	}
	defer s.DBAdmin.forget()
	if err := s.Sites.Delete(r.Context(), site.ID); err != nil {
		back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, "")
		return
	}
	back(w, r, "/", nil, "Site șters: "+site.Domain)
}

func (s *Server) siteSSL(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	res, err := s.Sites.IssueSSL(issueCtx(r), site.ID)
	back(w, r, s.sslReturn(r, fmt.Sprintf("/sites/%d", site.ID)), err, issuedMsg(res))
}

func issuedMsg(res sites.Issued) string {
	msg := "Certificat SSL emis și instalat"
	if res.Wildcard {
		msg = "Certificat SSL wildcard emis și instalat, valabil și pentru subdomenii"
	}
	if len(res.Skipped) > 0 {
		msg += ". Fără " + strings.Join(res.Skipped, ", ") + ": DNS-ul lor nu duce spre acest server"
	}
	if res.Problem != nil {
		msg += ". Nu acoperă tot ce ar trebui, detaliile sunt lângă certificat"
	}
	return msg
}

// issueCtx survives a closed browser tab: an order cut half way still counts
// against the authority's limits.
func issueCtx(r *http.Request) context.Context { return context.WithoutCancel(r.Context()) }

// sslReturn goes back to the certificate list when the button was there.
func (s *Server) sslReturn(r *http.Request, def string) string {
	if r.FormValue("from") == "settings" && user(r).IsAdmin() {
		return "/settings#ssl"
	}
	return def
}

func (s *Server) panelSSL(w http.ResponseWriter, r *http.Request) {
	err := s.Sites.IssuePanelSSL(issueCtx(r))
	back(w, r, s.sslReturn(r, "/"), err, "Certificat emis pentru "+s.PanelHost)
}

// --- databases ---

func (s *Server) createDB(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	engine := r.FormValue("engine")
	if engine == "" {
		engine = "mariadb"
	}
	d, pass, err := s.Sites.CreateDatabaseIn(r.Context(), site.ID, r.FormValue("name"), engine)
	if err != nil {
		back(w, r, fmt.Sprintf("/sites/%d#db", site.ID), err, "")
		return
	}
	// The password is shown once, through the one-shot flash cookie, and
	// never stored.
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: urlq("ok|Baza " + d.Name + " a fost creată. Utilizator: " + d.User +
		" · parolă: " + pass + " · host: " + dbHost(d) + ". Copiaz-o acum: nu va mai fi afișată."), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, fmt.Sprintf("/sites/%d#db", site.ID), http.StatusSeeOther)
}

func dbHost(d *store.Database) string {
	if d.IsPostgres() {
		return "127.0.0.1, port 5432"
	}
	return "localhost"
}

func (s *Server) deleteDB(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	dbID, err := idParam(r, "db")
	if err == nil {
		err = s.Sites.DeleteDatabase(r.Context(), site.ID, dbID)
		s.DBAdmin.forget()
	}
	back(w, r, fmt.Sprintf("/sites/%d#db", site.ID), err, "Baza de date a fost ștearsă")
}

// --- file manager ---

func (s *Server) openFM(w http.ResponseWriter, r *http.Request) (*store.Site, *files.FM, bool) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return nil, nil, false
	}
	fm, err := files.Open(s.Sites.OLS.SiteRoot(site.Domain))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return nil, nil, false
	}
	return site, fm, true
}

func (s *Server) files(w http.ResponseWriter, r *http.Request) {
	site, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	dir := files.Clean(r.URL.Query().Get("p"))
	entries, err := fm.List(dir)
	if err != nil {
		if dir != "." {
			back(w, r, fmt.Sprintf("/sites/%d/files", site.ID), err, "")
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "files", site.Domain+" · fișiere", map[string]any{
		"Site": site, "Dir": dir, "Entries": entries,
		"UploadOK": files.UploadAllowed(dir), "InWeb": dir == "public_html" || strings.HasPrefix(dir, "public_html/"),
		"InPrivate": dir == files.PrivateDir || strings.HasPrefix(dir, files.PrivateDir+"/"),
		"CanCopy":   sites.MoveAllowed(dir),
		"AV":        s.Sites.AV.On(),
		"AllHosts":  s.Sites.Hosts(site),
	}, "", "")
}

// fileDirs lists the directories inside one, for the dialog that moves files.
func (s *Server) fileDirs(w http.ResponseWriter, r *http.Request) {
	_, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	dir := files.Clean(r.URL.Query().Get("p"))
	entries, err := fm.List(dir)
	if err != nil {
		http.Error(w, "directorul nu poate fi citit", http.StatusNotFound)
		return
	}
	out := struct {
		Dir  string   `json:"dir"`
		OK   bool     `json:"ok"` // files may be moved here
		Dirs []string `json:"dirs"`
	}{dir, sites.MoveAllowed(dir), []string{}}
	for _, e := range entries {
		if e.IsDir && (dir != "." || files.UploadAllowed(e.Path)) {
			out.Dirs = append(out.Dirs, e.Name)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) editFile(w http.ResponseWriter, r *http.Request) {
	site, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	p := files.Clean(r.URL.Query().Get("p"))
	text, err := fm.ReadText(p)
	if err != nil {
		back(w, r, fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(path.Dir(p))), err, "")
		return
	}
	s.render(w, r, "edit", p, map[string]any{"Site": site, "Path": p, "Text": text}, "", "")
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	_, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	p := files.Clean(r.URL.Query().Get("p"))
	f, err := fm.Open(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(path.Base(p)))
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	_, _ = io.Copy(w, f)
}

func (s *Server) fileOp(w http.ResponseWriter, r *http.Request) {
	site, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	dir := files.Clean(r.FormValue("dir"))
	to := fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(dir))
	switch r.PathValue("op") {
	case "copy":
		paths, dst := r.Form["path"], files.Clean(r.FormValue("to"))
		s.long(w, r, to, site.Domain+": copierea în "+dst, site.ID, func(ctx context.Context) longDone {
			n, err := s.Sites.CopyFiles(ctx, site.ID, paths, dst)
			if err != nil {
				return longDone{to: to, err: err}
			}
			return longDone{to: fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(dst)), msg: fmt.Sprintf("Copiate în %s: %d", dst, n) + s.sweptNote(site.ID)}
		})
		return
	case "archive":
		paths, dst, name, gz := r.Form["path"], files.Clean(r.FormValue("to")), r.FormValue("name"), r.FormValue("format") == "tar.gz"
		s.long(w, r, to, site.Domain+": arhivarea", site.ID, func(ctx context.Context) longDone {
			out, left, err := s.Sites.ArchiveFiles(ctx, site.ID, paths, dst, name, gz)
			if err != nil {
				return longDone{to: to, err: err}
			}
			msg := "Arhivă creată: " + out
			if left > 0 {
				msg += fmt.Sprintf("; fără %d fișier(e) secrete, pentru că arhiva e în public_html/", left)
			}
			return longDone{to: fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(dst)), msg: msg}
		})
		return
	case "upload":
		if !files.UploadAllowed(dir) {
			back(w, r, to, files.ErrUploadDir, "")
			return
		}
		list, err := stage(r, fm)
		if err != nil {
			back(w, r, to, err, "")
			return
		}
		by, extract := uploaderOf(r), r.FormValue("extract") == "1"
		// Scanning and unpacking can take longer than the browser waits.
		s.long(w, r, to, site.Domain+": încărcarea fișierelor", site.ID, func(ctx context.Context) longDone {
			fm, err := files.Open(s.Sites.OLS.SiteRoot(site.Domain)) // the page's own is closed by then
			if err != nil {
				return longDone{to: to, err: err}
			}
			defer fm.Close()
			msg, err := s.upload(ctx, by, site, fm, dir, list, extract)
			return longDone{to: to, msg: msg, err: err}
		})
		return
	case "unpack":
		p, dst, replace := files.Clean(r.FormValue("path")), files.Clean(r.FormValue("to")), r.FormValue("replace") == "1"
		s.long(w, r, to, site.Domain+": dezarhivarea "+path.Base(p), site.ID, func(ctx context.Context) longDone {
			n, err := s.Sites.UnpackFile(ctx, site.ID, p, dst, replace)
			if err != nil {
				return longDone{to: to, err: err}
			}
			return longDone{to: fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(dst)), msg: fmt.Sprintf("%s: %d fișier(e) dezarhivate în %s", path.Base(p), n, dst) + s.sweptNote(site.ID)}
		})
		return
	case "delete-many":
		paths := r.Form["path"]
		s.long(w, r, to, site.Domain+": ștergerea fișierelor", site.ID, func(context.Context) longDone {
			n, secrets, err := s.Sites.DeleteFiles(site.ID, paths)
			msg := fmt.Sprintf("Șterse: %d", n)
			if secrets > 0 {
				msg += fmt.Sprintf("; %d fișier(e) secrete ale lor au rămas în private_html/ (vezi Secrete)", secrets)
			}
			return longDone{to: to, err: err, msg: msg}
		})
		return
	}
	var err error
	var msg string
	switch r.PathValue("op") {
	case "mkdir":
		err = fm.Mkdir(path.Join(dir, r.FormValue("name")))
		msg = "Director creat"
	case "newfile":
		err = fm.WriteText(path.Join(dir, r.FormValue("name")), "")
		msg = "Fișier creat"
	case "rename":
		if err = s.keepDocRoot(site, r.FormValue("path")); err == nil {
			err = s.Sites.WithAccess(site, func() error {
				return fm.Rename(r.FormValue("path"), path.Join(dir, r.FormValue("name")))
			})
		}
		msg = "Redenumit"
	case "delete":
		if err = s.keepDocRoot(site, r.FormValue("path")); err == nil {
			err = s.Sites.WithAccess(site, func() error { return fm.Remove(r.FormValue("path")) })
		}
		msg = "Șters"
	case "move":
		dst := files.Clean(r.FormValue("to"))
		var n int
		var note string
		if n, note, err = s.Sites.MoveFiles(site.ID, r.Form["path"], dst); err == nil {
			to = fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(dst))
			msg = fmt.Sprintf("Mutate în %s: %d", dst, n)
			if note != "" {
				msg += ". " + note
			}
		}
	case "chmod":
		var m uint64
		m, err = strconv.ParseUint(strings.TrimSpace(r.FormValue("mode")), 8, 32)
		if err == nil {
			err = fm.Chmod(r.FormValue("path"), modeOf(m))
		}
		msg = "Permisiuni schimbate"
	case "save":
		p := files.Clean(r.FormValue("path"))
		err = fm.WriteText(p, strings.ReplaceAll(r.FormValue("content"), "\r\n", "\n"))
		to = fmt.Sprintf("/sites/%d/files/edit?p=%s", site.ID, urlq(p))
		msg = "Salvat"
	default:
		http.NotFound(w, r)
		return
	}
	switch r.PathValue("op") {
	case "upload", "rename", "save", "newfile", "move":
		// A secret that just landed in public_html does not wait for the
		// next round.
		msg += s.sweptNote(site.ID)
	}
	back(w, r, to, err, msg)
}

// sweptNote looks for secrets in the site's public_html and says how many
// were moved.
func (s *Server) sweptNote(siteID int64) string {
	n := len(s.Sites.SweepSecretsLogged(siteID))
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("; %d fișier(e) secrete au fost mutate în private_html/ (vezi Secrete)", n)
}

var captchaKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{0,200}$`)

// saveCaptcha stores the provider and keys. An empty secret field keeps the
// saved secret.
func (s *Server) saveCaptcha(r *http.Request) error {
	prov := r.FormValue("provider")
	if prov != "" && prov != "off" && prov != captcha.Turnstile && prov != captcha.Recaptcha {
		return fmt.Errorf("furnizor captcha necunoscut")
	}
	set := map[string]string{"captcha_provider": prov}
	for _, k := range []string{"turnstile_site_key", "turnstile_secret", "recaptcha_site_key", "recaptcha_secret"} {
		v := strings.TrimSpace(r.FormValue(k))
		if !captchaKeyRe.MatchString(v) {
			return fmt.Errorf("cheie invalidă: %s", k)
		}
		if strings.HasSuffix(k, "_secret") && v == "" && r.FormValue("clear_"+k) != "1" {
			continue
		}
		set[k] = v
	}
	for k, v := range set {
		if err := s.Store.SetSetting(k, v); err != nil {
			return err
		}
	}
	return nil
}
