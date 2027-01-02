package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cms"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

var wpTabs = []string{"overview", "plugins", "themes", "users", "access", "settings", "tools"}

type wpLang struct{ Code, Name string }

var wpLangs = []wpLang{{"ro_RO", "Română"}, {"ru_RU", "Русский"}, {"en_US", "English (US)"}, {"en_GB", "English (UK)"}, {"uk", "Українська"},
	{"bg_BG", "Български"}, {"de_DE", "Deutsch"}, {"es_ES", "Español"}, {"fr_FR", "Français"}, {"it_IT", "Italiano"}, {"hu_HU", "Magyar"}, {"pl_PL", "Polski"}, {"tr_TR", "Türkçe"}}

type wpGuest struct {
	sites.WPGuest
	Name   string // the address, without the size of a network of one
	Banned string // the protection blocks it
}

// wpView is the WordPress page of one domain.
type wpView struct {
	Host       sites.HostInfo
	URL        string
	Tab        string
	Info       *sites.WPInfo
	Refreshing bool
	Maint      bool
	RealCron   bool
	Langs      []wpLang
	Query      string
	Found      []cms.Found
	FoundErr   string
	Access     sites.WPAccess
	Guests     []wpGuest
	MyIP       string
	MyIPOK     bool
	CanInstall bool
	Admin      sites.WPUser // who the login button opens the administration as
	Permalinks []wpLang
}

// Have reports whether a found plugin or theme is installed already.
func (v *wpView) Have(slug string) bool {
	l := v.Info.Plugins
	if v.Tab == "themes" {
		l = v.Info.Themes
	}
	return slices.ContainsFunc(l, func(p sites.WPPlugin) bool { return p.Slug == slug })
}

func (s *Server) wordpressPage(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	data := map[string]any{"Site": site, "Off": s.Sites.WPOff(site)}
	if data["Off"] != "" {
		s.render(w, r, "wordpress", site.Domain+" · WordPress", data, "", "")
		return
	}
	hosts := s.Sites.Hosts(site)
	i := slices.IndexFunc(hosts, func(h sites.HostInfo) bool { return h.Host == r.FormValue("host") })
	if i < 0 {
		i = max(0, slices.IndexFunc(hosts, func(h sites.HostInfo) bool { return h.WordPress }))
	}
	h := hosts[i]
	data["H"] = s.hostView(r, site, h.Host)
	v := &wpView{Host: h, Tab: r.FormValue("tab"), URL: "http://" + h.Host + "/", MyIP: clientIP(r), Langs: wpLangs}
	if h.SSL {
		v.URL = "https://" + h.Host + "/"
	}
	if !slices.Contains(wpTabs, v.Tab) {
		v.Tab = wpTabs[0]
	}
	run := s.Sites.WPRun(site)
	busy := run != nil && run.Running
	if h.WordPress {
		if !busy {
			s.Sites.RefreshWP(site, h.Host, false)
		}
		v.Info, v.Refreshing = s.Sites.WPInfo(site, h.Host), s.Sites.WPRefreshing(site.ID, h.Host)
		v.Maint, v.RealCron = s.Sites.WPMaintenance(site, h), s.Sites.WPRealCron(site.ID, h.Dir)
		s.wpAccessView(v, site)
		if v.Info != nil {
			if l := v.Info.Locale; !slices.ContainsFunc(wpLangs, func(x wpLang) bool { return x.Code == l }) {
				v.Langs = append([]wpLang{{l, l}}, wpLangs...)
			}
			v.Permalinks = wpPermalinks(v.Info.Options["permalink_structure"])
			for _, x := range v.Info.Users {
				if mine := user(r) != nil && user(r).Email != "" && strings.EqualFold(x.Email, user(r).Email); x.Role == "administrator" && (v.Admin.ID == 0 || mine) {
					v.Admin = x
				}
			}
		}
		if v.Query = strings.TrimSpace(r.FormValue("q")); v.Query != "" && v.Info != nil && len(v.Query) <= 100 && (v.Tab == "plugins" || v.Tab == "themes") {
			var err error
			if v.Found, err = s.Sites.WPCLI.Search(r.Context(), strings.TrimSuffix(v.Tab, "s"), v.Query); err != nil {
				v.FoundErr = err.Error()
			}
		}
	} else {
		v.CanInstall = s.Sites.WPCanInstall(site, h)
	}
	data["Hosts"], data["WP"], data["Run"], data["Busy"] = hosts, v, run, busy
	data["Output"] = s.Sites.WPOutput(site.ID)
	if u := user(r); u != nil {
		data["MyEmail"] = u.Email
	}
	s.render(w, r, "wordpress", site.Domain+" · WordPress", data, "", "")
}

func (s *Server) wpAccessView(v *wpView, site *store.Site) {
	v.Access = s.Sites.WPAccess(site.ID, v.Host.Host)
	v.MyIPOK = v.Access.Has(v.MyIP)
	if p, ok := netip.ParseAddr(v.MyIP); ok != nil || !p.IsValid() {
		v.MyIP = ""
	}
	if len(v.Access.List) == 0 {
		return
	}
	bans, _ := s.Store.IPBans(time.Now())
	for _, g := range v.Access.List {
		x := wpGuest{WPGuest: g, Name: strings.TrimSuffix(strings.TrimSuffix(g.CIDR, "/32"), "/128")}
		p, err := netip.ParsePrefix(g.CIDR)
		for _, b := range bans {
			n, berr := netip.ParsePrefix(b.IP)
			if a, aerr := netip.ParseAddr(b.IP); aerr == nil {
				n, berr = netip.PrefixFrom(a, a.BitLen()), nil
			}
			// A ban of one address in a network is not one of the network.
			if err == nil && berr == nil && n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
				x.Banned = "până la " + b.Until.Format("2006-01-02 15:04")
				if b.Permanent() {
					x.Banned = "permanent"
				}
				break
			}
		}
		v.Guests = append(v.Guests, x)
	}
}

// wpPermalinks are the usual address shapes, with the site's own.
func wpPermalinks(cur string) []wpLang {
	out := []wpLang{{"/%postname%/", "Numele articolului: /exemplu/"}, {"/%year%/%monthnum%/%day%/%postname%/", "Zi și nume: /2027/01/31/exemplu/"},
		{"/%year%/%monthnum%/%postname%/", "Lună și nume: /2027/01/exemplu/"}, {"/%category%/%postname%/", "Categorie și nume: /noutati/exemplu/"}, {"", "Simplu: /?p=123"}}
	if !slices.ContainsFunc(out, func(l wpLang) bool { return l.Code == cur }) {
		out = append([]wpLang{{cur, cur}}, out...)
	}
	return out
}

// wordpressState answers the page while an operation runs.
func (s *Server) wordpressState(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	var out struct {
		Running bool   `json:"running"`
		Step    string `json:"step"`
		Output  string `json:"output"`
	}
	if h := r.FormValue("host"); h != "" {
		out.Running, out.Step = s.Sites.WPRefreshing(site.ID, h), "Citesc ce are WordPress"
	} else if l := s.Sites.WPRun(site); l != nil {
		out.Running, out.Step, out.Output = l.Running, l.Step, s.Sites.WPOutput(site.ID)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// wpLoginPage leads to the site. A redirect would be refused by the page's
// own policy, which keeps forms on the panel.
var wpLoginPage = template.Must(template.New("wplogin").Parse(`<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url={{.}}"><title>WordPress</title><p>Se deschide WordPress. <a href="{{.}}" rel="noreferrer">Continuă</a></p></html>`))

func (s *Server) wordpressOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	host, op, tab, on := r.FormValue("host"), r.PathValue("op"), r.FormValue("tab"), r.FormValue("on") == "1"
	to := fmt.Sprintf("/sites/%d/wordpress?%s", site.ID, url.Values{"host": {host}, "tab": {tab}}.Encode())
	var err error
	msg := ""
	switch op {
	case "login":
		var link string
		id, _ := strconv.ParseInt(r.FormValue("user"), 10, 64)
		if link, err = s.Sites.WPLogin(site.ID, host, id); err == nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_ = wpLoginPage.Execute(w, link)
			return
		}
	case "access":
		only := r.FormValue("only") == "1"
		err = s.Sites.SetWPAccess(site.ID, host, only, r.FormValue("xmlrpc") == "1")
		msg = "Oricine poate deschide pagina de login, în afară de IP-urile blocate."
		if only {
			msg = "Doar adresele din listă mai pot deschide wp-login.php și wp-admin."
		}
	case "access-add":
		err = s.Sites.AddWPGuest(site.ID, host, r.FormValue("ip"), r.FormValue("note"))
		msg = "Adresa e în listă."
	case "access-delete":
		err = s.Sites.DropWPGuest(site.ID, host, r.FormValue("ip"))
		msg = "Adresa a fost scoasă din listă."
	default:
		var o sites.WPOpts
		if o, err = s.wpOpts(r, site, op); err == nil {
			o.On = on
			if err = s.Sites.StartWP(site.ID, host, op, o); err != nil && o.Zip != "" {
				if fm, ferr := files.Open(s.Sites.OLS.SiteRoot(site.Domain)); ferr == nil {
					_ = fm.RemoveOne(o.Zip)
					fm.Close()
				}
			}
		}
	}
	back(w, r, to, err, msg)
}

var wpDateRe = regexp.MustCompile(`^[A-Za-z0-9 ,.:/\\-]{1,40}$`)

// wpOpts reads an operation's form.
func (s *Server) wpOpts(r *http.Request, site *store.Site, op string) (o sites.WPOpts, err error) {
	f := func(k string) string { return strings.TrimSpace(r.FormValue(k)) }
	o = sites.WPOpts{Activate: f("activate") == "1", Old: f("old"), New: f("new"), Lang: f("lang")}
	num := func(k string) int {
		n, _ := strconv.Atoi(f(k))
		return n
	}
	switch op {
	case "install":
		o.Admin = cms.Admin{Title: f("wp_title"), User: f("wp_user"), Password: r.FormValue("wp_password"), Email: f("wp_email")}
	case "plugin-install", "theme-install":
		if r.MultipartForm != nil && len(r.MultipartForm.File["file"]) > 0 {
			o.Zip, err = s.wpZip(r, site)
			return o, err
		}
		o.Items = []string{wpSlug(f("slug"))}
	case "user-add", "user-save":
		if a, err := mail.ParseAddress(f("email")); err != nil || a.Address != f("email") {
			return o, errors.New("adresa de e-mail e invalidă")
		}
		pass := r.FormValue("pass")
		if (op == "user-add" || pass != "") && len(pass) < 10 {
			return o, errors.New("parola trebuie să aibă cel puțin 10 caractere")
		}
		if f("role") == "" {
			return o, errors.New("alege rolul")
		}
		o.Args = map[string]any{"id": num("user"), "login": f("login"), "email": f("email"), "name": f("name"), "role": f("role"), "pass": pass}
	case "user-delete":
		o.Args = map[string]any{"id": num("user"), "to": num("to")}
	case "clean":
		what := r.Form["what"]
		if len(what) == 0 {
			return o, errors.New("alege ce se șterge")
		}
		o.Args = map[string]any{"what": what}
	case "options":
		o.Args, err = wpOptionArgs(f)
	default:
		if o.Items = r.Form["item"]; f("only") != "" { // the button of one row
			o.Items = []string{f("only")}
		}
	}
	return o, err
}

// wpSlug takes a name from an address on wordpress.org too.
func wpSlug(v string) string {
	if u, err := url.Parse(v); err == nil && u.Host != "" {
		v = path.Base(strings.TrimSuffix(u.Path, "/"))
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func wpOptionArgs(f func(string) string) (map[string]any, error) {
	v := map[string]string{}
	for _, k := range []string{"blogname", "blogdescription", "admin_email", "timezone_string", "date_format", "time_format", "default_role", "permalink_structure"} {
		v[k] = f(k)
	}
	if v["blogname"] == "" {
		return nil, errors.New("titlul site-ului e obligatoriu")
	}
	if a, err := mail.ParseAddress(v["admin_email"]); err != nil || a.Address != v["admin_email"] {
		return nil, errors.New("adresa de e-mail a administrării e invalidă")
	}
	for _, k := range []string{"date_format", "time_format"} {
		if !wpDateRe.MatchString(v[k]) {
			return nil, errors.New("format de dată sau de oră invalid")
		}
	}
	if p := v["permalink_structure"]; p != "" && (!strings.HasPrefix(p, "/") || !strings.Contains(p, "%") || strings.ContainsAny(p, " <>\"'\\")) {
		return nil, errors.New("structura legăturilor permanente e invalidă")
	}
	for k, top := range map[string]int{"posts_per_page": 100, "start_of_week": 6} {
		n, err := strconv.Atoi(f(k))
		if err != nil || n < 0 || n > top || n == 0 && k == "posts_per_page" {
			return nil, fmt.Errorf("valoare invalidă: %s", f(k))
		}
		v[k] = strconv.Itoa(n)
	}
	for _, k := range []string{"blog_public", "users_can_register"} {
		v[k] = "0"
		if f(k) == "1" {
			v[k] = "1"
		}
	}
	v["default_comment_status"] = "closed"
	if f("default_comment_status") == "1" {
		v["default_comment_status"] = "open"
	}
	v["show_on_front"], v["page_on_front"], v["page_for_posts"] = "posts", "0", "0"
	if n, _ := strconv.Atoi(f("page_on_front")); n > 0 {
		v["show_on_front"], v["page_on_front"] = "page", strconv.Itoa(n)
		if p, _ := strconv.Atoi(f("page_for_posts")); p > 0 {
			if p == n {
				return nil, errors.New("prima pagină și pagina cu articole trebuie să fie diferite")
			}
			v["page_for_posts"] = strconv.Itoa(p)
		}
	}
	return map[string]any{"options": v}, nil
}

// wpZip stages and scans the archive of a plugin or theme.
func (s *Server) wpZip(r *http.Request, site *store.Site) (string, error) {
	fh := r.MultipartForm.File["file"][0]
	name := path.Base(strings.ReplaceAll(fh.Filename, "\\", "/"))
	if !strings.HasSuffix(strings.ToLower(name), ".zip") {
		return "", errors.New("alege arhiva .zip a pluginului sau a temei")
	}
	f, err := fh.Open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	fm, err := files.Open(s.Sites.OLS.SiteRoot(site.Domain))
	if err != nil {
		return "", err
	}
	defer fm.Close()
	staged, err := fm.Stage(name, f)
	if err != nil {
		return "", err
	}
	if err := s.scan(r.Context(), uploaderOf(r), site, fm, staged, name); err != nil {
		_ = fm.RemoveOne(staged)
		return "", err
	}
	return staged, nil
}
