package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/bots"
	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Security and processing rules that the panel writes in Cloudflare, within
// what the Free plan allows: 5 custom rules, 1 rate limiting rule (path only,
// 10 seconds), 10 cache rules, 10 redirects, 10 transform rules, expressions
// without regular expressions and up to 4096 characters. The rules carry a
// ref that starts with cfRef; the ones the user made are never changed.
//
// They work only for names behind Cloudflare's proxy.

const (
	SettingCFProtect = "cloudflare_protect"
	cfRef            = "hpanel_"
)

// CFProtect is the choice of rules, the same for every domain.
type CFProtect struct {
	Attacks   bool // secret files, attack programs
	XMLRPC    bool // WordPress xmlrpc.php
	Login     bool // a check before the login pages
	Bots      bool // the robots refused by the site
	RateLimit bool // too many tries on the login pages
	// Countries (ISO codes) and what they mean: "" = off, "only" = visitors
	// from elsewhere are checked, "from" = visitors from there are.
	Countries   []string
	CountryMode string
	HTTPS       bool
	Browser     bool // Browser Integrity Check
	Headers     bool
	Cache       bool
	Speed       bool
}

// CFProtectDefault is used until the administrator chooses.
func CFProtectDefault() CFProtect {
	return CFProtect{Attacks: true, XMLRPC: true, Login: true, Bots: true, RateLimit: true, HTTPS: true, Browser: true, Headers: true, Cache: true, Speed: true}
}

func (m *Manager) CFProtect() CFProtect {
	p := CFProtectDefault()
	if v := m.Store.Setting(SettingCFProtect); v != "" {
		p = CFProtect{}
		_ = json.Unmarshal([]byte(v), &p)
	}
	return p
}

var countryRe = regexp.MustCompile(`^[A-Z]{2}$`)

// SaveCFProtect checks and saves the choice; countries is as typed.
func (m *Manager) SaveCFProtect(p CFProtect, countries string) error {
	p.Countries = nil
	for _, c := range strings.FieldsFunc(strings.ToUpper(countries), func(r rune) bool { return strings.ContainsRune(",; \n\r\t", r) }) {
		if !countryRe.MatchString(c) {
			return fmt.Errorf("cod de țară necunoscut: %s (exemplu: RO, MD)", c)
		}
		if !slices.Contains(p.Countries, c) {
			p.Countries = append(p.Countries, c)
		}
	}
	switch p.CountryMode {
	case "":
	case "only", "from":
		if len(p.Countries) == 0 {
			return errors.New("scrie cel puțin un cod de țară")
		}
	default:
		return errors.New("alegere necunoscută pentru țări")
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(SettingCFProtect, string(b))
}

// CFProtectState is what was done in one zone.
type CFProtectState struct {
	At       time.Time // last applied; zero = not applied
	Rules    int
	Problems []string
	// Prev are the zone's settings from before, put back on removal.
	Prev map[string]string
	// Redirect: "" none, "root" www → domain, "www" domain → www.
	Redirect string
	Attack   bool // Under Attack mode, turned on from the panel
}

func (s CFProtectState) On() bool { return !s.At.IsZero() }

func protectKey(zone string) string { return "cf_zone:" + zone }

func (m *Manager) CFProtectState(zone string) (s CFProtectState) {
	_ = json.Unmarshal([]byte(m.Store.Setting(protectKey(zone))), &s)
	return s
}

func (m *Manager) saveProtectState(zone string, s CFProtectState) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(protectKey(zone), string(b))
}

// cfPhase is a group of rules with its limit on the Free plan and the
// permission the token needs.
type cfPhase struct {
	name, perm string
	limit      int
}

var (
	phaseWAF      = cfPhase{"http_request_firewall_custom", "Zone → Zone WAF → Edit", 5}
	phaseRate     = cfPhase{"http_ratelimit", "Zone → Zone WAF → Edit", 1}
	phaseCache    = cfPhase{"http_request_cache_settings", "Zone → Cache Rules → Edit", 10}
	phaseRedirect = cfPhase{"http_request_dynamic_redirect", "Zone → Single Redirect → Edit", 10}
	phaseHeaders  = cfPhase{"http_response_headers_transform", "Zone → Transform Rules → Edit", 10}
	cfPhases      = []cfPhase{phaseWAF, phaseRate, phaseCache, phaseRedirect, phaseHeaders}
)

const (
	permSettings = "Zone → Zone Settings → Edit"
	permPurge    = "Zone → Cache Purge → Purge"
)

// CFPermissions are the token permissions the page asks for.
var CFPermissions = []string{"Zone → Zone → Read", "Zone → DNS → Edit", phaseWAF.perm, phaseCache.perm, phaseRedirect.perm, phaseHeaders.perm, permSettings, permPurge}

// CFTokenURL opens Cloudflare's token form with the permissions that have a
// documented key filled in; the others are added by hand.
var CFTokenURL = "https://dash.cloudflare.com/profile/api-tokens?" + url.Values{
	"permissionGroupKeys": {`[{"key":"zone","type":"read"},{"key":"dns","type":"edit"},{"key":"zone_settings","type":"edit"},{"key":"cache","type":"purge"}]`},
	"accountId":           {"*"}, "zoneId": {"all"}, "name": {"hpanel"}}.Encode()

// ruleNames are the rules as the page and the messages call them.
var ruleNames = map[string]string{
	"attacks": "fișiere secrete și programe de atac", "login": "verificare la autentificare", "bots": "boți refuzați",
	"countries": "țări", "ratelimit": "limită la autentificare", "assets": "cache pentru fișierele WordPress",
	"nocache": "fără cache la administrare", "redirect": "redirecționare www", "headers": "antete de securitate",
}

// cfScope is what the rules of one zone are made for.
type cfScope struct {
	zone     string
	serverIP string   // the server's own requests are let through ("" = unknown)
	service  []string // names of the panel and the webmail
	bots     bots.Set
	redirect string
}

func quoted(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	return strings.Join(q, " ")
}

// anyOf joins one comparison for each value.
func anyOf(field, op string, values []string) string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = field + " " + op + " " + quoted([]string{v})
	}
	return "(" + strings.Join(out, " or ") + ")"
}

func endsWith(field string, values []string) string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = "ends_with(" + field + ", " + quoted([]string{v}) + ")"
	}
	return "(" + strings.Join(out, " or ") + ")"
}

// loginPaths are the login pages of the panel and of common programs.
var loginPaths = []string{"/wp-login.php", "/administrator/index.php", "/admin/login", "/admin/login.php", "/user/login", "/login"}

const lowPath = "lower(http.request.uri.path)"

// rules are the rules for a zone, by phase, most important first: when the
// plan has no room for all, the last ones are left out.
func (p CFProtect) rules(s cfScope) map[string][]cloudflare.Rule {
	out := map[string][]cloudflare.Rule{}
	add := func(ph cfPhase, r cloudflare.Rule) {
		r.Description = "hpanel: " + ruleNames[r.Ref]
		r.Ref, r.Enabled = cfRef+r.Ref, true
		out[ph.name] = append(out[ph.name], r)
	}
	// Certificates are proved under /.well-known/.
	const acme = ` and not starts_with(http.request.uri.path, "/.well-known/")`
	own := acme
	if s.serverIP != "" {
		own += " and ip.src ne " + s.serverIP
	}

	var bad []string
	if p.Attacks {
		bad = append(bad,
			anyOf(lowPath, "contains", []string{"/.env", "/.git/", "/.svn/", "/.hg/", "/.aws/", "/.ssh/", "/.htpasswd", "/.htaccess", "/wp-config.", "eval-stdin.php"}),
			endsWith(lowPath, []string{".sql", ".sql.gz", ".sql.zip"}),
			"(not starts_with(http.user_agent, \"WordPress/\") and "+anyOf("lower(http.user_agent)", "contains", bots.Tools)+")")
	}
	if p.XMLRPC {
		// Automattic's network: Jetpack needs it.
		bad = append(bad, `(ends_with(`+lowPath+`, "/xmlrpc.php") and ip.src.asnum ne 2635)`)
	}
	if len(bad) > 0 {
		add(phaseWAF, cloudflare.Rule{Ref: "attacks", Action: "block", Expression: "(" + strings.Join(bad, " or ") + ")" + own})
	}
	notService := ""
	if len(s.service) > 0 {
		notService = " and not http.host in {" + quoted(s.service) + "}"
	}
	if p.Login {
		add(phaseWAF, cloudflare.Rule{Ref: "login", Action: "managed_challenge", Expression: `(ends_with(` + lowPath + `, "/wp-login.php") or starts_with(` + lowPath +
			`, "/administrator/") or starts_with(` + lowPath + `, "/phpmyadmin") or (starts_with(` + lowPath + `, "/wp-admin/") and not http.request.uri.path in {"/wp-admin/admin-ajax.php" "/wp-admin/admin-post.php"}))` + notService + own})
	}
	if p.Bots {
		var names []string
		for _, k := range bots.Kinds {
			if s.bots.Has(k.Key) {
				for _, n := range k.Names {
					if !slices.Contains(bots.Tools, n) { // in the first rule
						names = append(names, n)
					}
				}
			}
		}
		if len(names) > 0 {
			add(phaseWAF, cloudflare.Rule{Ref: "bots", Action: "block", Expression: anyOf("http.user_agent", "contains", names) +
				` and not starts_with(http.user_agent, "WordPress/") and http.request.uri.path ne "/robots.txt"` + own})
		}
	}
	if p.CountryMode != "" && len(p.Countries) > 0 {
		not := ""
		if p.CountryMode == "only" {
			not = "not "
		}
		add(phaseWAF, cloudflare.Rule{Ref: "countries", Action: "managed_challenge",
			Expression: not + "ip.src.country in {" + quoted(p.Countries) + "} and not cf.client.bot" + own})
	}
	if p.RateLimit {
		// Only the path can be used here on the Free plan.
		add(phaseRate, cloudflare.Rule{Ref: "ratelimit", Action: "block", Expression: "http.request.uri.path in {" + quoted(loginPaths) + "}",
			RateLimit: map[string]any{"characteristics": []string{"cf.colo.id", "ip.src"}, "period": 10, "requests_per_period": 10, "mitigation_timeout": 10}})
	}
	if p.Cache {
		// Only WordPress' public files: elsewhere an image may be private.
		add(phaseCache, cloudflare.Rule{Ref: "assets", Action: "set_cache_settings",
			Expression: `(starts_with(http.request.uri.path, "/wp-content/") or starts_with(http.request.uri.path, "/wp-includes/")) and http.request.uri.path.extension in {"css" "js" "jpg" "jpeg" "png" "gif" "webp" "avif" "svg" "ico" "woff" "woff2" "ttf" "otf" "eot"}` + notService,
			Params: map[string]any{"cache": true, "edge_ttl": map[string]any{"mode": "override_origin", "default": 604800,
				"status_code_ttl": []any{map[string]any{"status_code_range": map[string]any{"from": 300}, "value": -1}}}}})
		admin := `starts_with(http.request.uri.path, "/wp-admin/") or ends_with(http.request.uri.path, "/wp-login.php") or starts_with(http.request.uri.path, "/administrator/")`
		if len(s.service) > 0 {
			admin += " or http.host in {" + quoted(s.service) + "}"
		}
		// Last, so that it wins.
		add(phaseCache, cloudflare.Rule{Ref: "nocache", Action: "set_cache_settings", Expression: "(" + admin + ")", Params: map[string]any{"cache": false}})
	}
	if p.Headers {
		set := func(v string) map[string]any { return map[string]any{"operation": "set", "value": v} }
		expr := "true"
		if len(s.service) > 0 { // these send their own
			expr = "not http.host in {" + quoted(s.service) + "}"
		}
		add(phaseHeaders, cloudflare.Rule{Ref: "headers", Action: "rewrite", Expression: expr, Params: map[string]any{"headers": map[string]any{
			"X-Content-Type-Options": set("nosniff"), "Referrer-Policy": set("strict-origin-when-cross-origin"), "X-Powered-By": map[string]any{"operation": "remove"}}}})
	}
	if from, to := "www."+s.zone, s.zone; s.redirect != "" {
		if s.redirect == "www" {
			from, to = to, from
		}
		add(phaseRedirect, cloudflare.Rule{Ref: "redirect", Action: "redirect", Expression: "http.host eq " + quoted([]string{from}) + acme,
			Params: map[string]any{"from_value": map[string]any{"status_code": 301, "preserve_query_string": true,
				"target_url": map[string]any{"expression": `concat("https://` + to + `", http.request.uri.path)`}}}})
	}
	return out
}

// cfSetting is a setting of a zone that a choice turns on; ok are the other
// values that are good too.
type cfSetting struct {
	name, value string
	ok          []string
}

func (p CFProtect) settings() []cfSetting {
	var out []cfSetting
	if p.HTTPS {
		out = append(out, cfSetting{"always_use_https", "on", nil}, cfSetting{"automatic_https_rewrites", "on", nil},
			cfSetting{"min_tls_version", "1.2", []string{"1.3"}}, cfSetting{"tls_1_3", "on", []string{"zrt"}})
	}
	if p.Browser {
		out = append(out, cfSetting{"browser_check", "on", nil})
	}
	if p.Speed {
		out = append(out, cfSetting{"http3", "on", nil}, cfSetting{"early_hints", "on", nil})
	}
	return out
}

// allSettings are the ones the panel may have changed in a zone.
func allSettings() []cfSetting { return CFProtectDefault().settings() }

// cfTrouble collects what went wrong in a zone, with the missing
// permissions of the token in one sentence.
type cfTrouble struct {
	perms, other []string
}

func (t *cfTrouble) add(what, perm string, err error) {
	if cloudflare.NoPermission(err) {
		if !slices.Contains(t.perms, perm) {
			t.perms = append(t.perms, perm)
		}
		return
	}
	t.other = append(t.other, what+": "+err.Error())
}

func (t *cfTrouble) list() []string {
	if len(t.perms) == 0 {
		return t.other
	}
	return append([]string{"tokenului îi lipsește permisiunea " + strings.Join(t.perms, "; ")}, t.other...)
}

// zoneScope finds what the rules of a zone need to know; proxied is false
// when no site there is behind Cloudflare's proxy.
func (m *Manager) zoneScope(z cloudflare.Zone, redirect string) (s cfScope, proxied bool, err error) {
	s = cfScope{zone: z.Name, redirect: redirect}
	if ip, err := m.serverIP(); err == nil {
		s.serverIP = ip.String()
	}
	in := func(h string) bool { return h == z.Name || under(h, z.Name) }
	list, err := m.Store.Sites()
	if err != nil {
		return s, false, err
	}
	all, err := m.Store.AllSiteHosts()
	if err != nil {
		return s, false, err
	}
	for _, h := range m.panelNames() {
		if in(h) {
			s.service = append(s.service, h)
		}
	}
	found := false
	for i := range list {
		site := &list[i]
		here := in(site.Domain) || slices.ContainsFunc(all[site.ID], func(h store.SiteHost) bool { return in(h.Host) })
		if !here {
			continue
		}
		proxied = proxied || site.CFProxied
		if in(site.Domain) {
			if site.PanelAlias {
				s.service = append(s.service, ols.PanelHosts(ols.Site{Domain: site.Domain})...)
			}
			if m.ownWebmail(site) {
				s.service = append(s.service, ols.WebmailHost(site.Domain))
			}
		}
		// A robot that one site lets in is not refused for the whole domain.
		set := m.BotSet(site)
		if !found {
			s.bots, found = set, true
		} else {
			s.bots = slices.DeleteFunc(slices.Clone(s.bots), func(k string) bool { return !set.Has(k) })
		}
	}
	if !found {
		return s, false, fmt.Errorf("%s nu e în panel: importă-l întâi", z.Name)
	}
	return s, proxied, nil
}

// ApplyCFProtect writes the chosen rules in a zone. Problems that leave the
// rest working are in the returned state.
func (m *Manager) ApplyCFProtect(ctx context.Context, zoneID string) (CFProtectState, error) {
	c, err := m.cfAPI()
	if err != nil {
		return CFProtectState{}, err
	}
	z, err := m.zoneByID(ctx, c, zoneID)
	if err != nil {
		return CFProtectState{}, err
	}
	m.cfRulesMu.Lock()
	defer m.cfRulesMu.Unlock()
	st := m.CFProtectState(zoneID)
	scope, proxied, err := m.zoneScope(z, st.Redirect)
	if err != nil {
		return st, err
	}
	p := m.CFProtect()
	var t cfTrouble
	st.Rules = 0
	worked := false
	rules := p.rules(scope)
	for _, ph := range cfPhases {
		limit := ph.limit
		if !z.Free() {
			limit = 0
		}
		want := rules[ph.name]
		skipped, err := c.PutRules(ctx, z.ID, ph.name, cfRef, want, limit)
		if err != nil {
			if len(want) > 0 || !cloudflare.NoPermission(err) {
				t.add("reguli ("+ph.name+")", ph.perm, err)
			}
			continue
		}
		st.Rules += len(want) - len(skipped)
		worked = worked || len(want) > len(skipped)
		if len(skipped) > 0 {
			var names []string
			for _, r := range skipped {
				names = append(names, ruleNames[strings.TrimPrefix(r, cfRef)])
			}
			t.other = append(t.other, fmt.Sprintf("planul Free nu mai are loc (cel mult %d de acest fel, iar tu ai deja reguli proprii), deci lipsesc: %s", ph.limit, strings.Join(names, ", ")))
		}
	}
	if st.Prev == nil {
		st.Prev = map[string]string{}
	}
	want := p.settings()
	for _, s := range allSettings() {
		if !slices.ContainsFunc(want, func(w cfSetting) bool { return w.name == s.name }) {
			m.restoreSetting(ctx, c, z.ID, s, &st, &t)
			continue
		}
		now, err := c.ZoneSetting(ctx, z.ID, s.name)
		if err == nil && now != s.value && !slices.Contains(s.ok, now) {
			if err = c.SetZoneSetting(ctx, z.ID, s.name, s.value); err == nil {
				if _, ok := st.Prev[s.name]; !ok {
					st.Prev[s.name] = now
				}
			}
		}
		if err != nil {
			t.add(s.name, permSettings, err)
		} else {
			worked = true
		}
	}
	if proxied {
		if err := m.fixSSLMode(ctx, c, z.ID); err != nil {
			t.add("SSL", permSettings, err)
		}
	} else {
		t.other = append(t.other, "domeniul nu trece prin proxy-ul Cloudflare (nor gri), deci regulile nu au efect până îl pornești")
	}
	if worked {
		st.At = time.Now()
	}
	st.Problems = t.list()
	return st, m.saveProtectState(zoneID, st)
}

// restoreSetting puts back a setting that the panel changed, unless somebody
// changed it again since.
func (m *Manager) restoreSetting(ctx context.Context, c CFAPI, zone string, s cfSetting, st *CFProtectState, t *cfTrouble) {
	old, ok := st.Prev[s.name]
	if !ok {
		return
	}
	now, err := c.ZoneSetting(ctx, zone, s.name)
	if err == nil && now == s.value {
		err = c.SetZoneSetting(ctx, zone, s.name, old)
	}
	if err != nil {
		t.add(s.name, permSettings, err)
		return
	}
	delete(st.Prev, s.name)
}

// RemoveCFProtect takes the panel's rules out of a zone and puts its
// settings back.
func (m *Manager) RemoveCFProtect(ctx context.Context, zoneID string) error {
	c, err := m.cfAPI()
	if err != nil {
		return err
	}
	m.cfRulesMu.Lock()
	defer m.cfRulesMu.Unlock()
	st := m.CFProtectState(zoneID)
	var t cfTrouble
	for _, ph := range cfPhases {
		if _, err := c.PutRules(ctx, zoneID, ph.name, cfRef, nil, 0); err != nil {
			t.add("reguli ("+ph.name+")", ph.perm, err)
		}
	}
	for _, s := range allSettings() {
		m.restoreSetting(ctx, c, zoneID, s, &st, &t)
	}
	if st.Problems = t.list(); len(st.Problems) == 0 {
		st = CFProtectState{Attack: st.Attack, Prev: st.Prev}
	}
	if err := m.saveProtectState(zoneID, st); err != nil {
		return err
	}
	if len(st.Problems) > 0 {
		return errors.New(strings.Join(st.Problems, "; "))
	}
	return nil
}

// SetCFRedirect chooses which of domain and www. leads to the other, and
// writes the rules again.
func (m *Manager) SetCFRedirect(ctx context.Context, zoneID, to string) (CFProtectState, error) {
	if to != "" && to != "root" && to != "www" {
		return CFProtectState{}, errors.New("redirecționare necunoscută")
	}
	m.cfRulesMu.Lock()
	st := m.CFProtectState(zoneID)
	st.Redirect = to
	err := m.saveProtectState(zoneID, st)
	m.cfRulesMu.Unlock()
	if err != nil {
		return st, err
	}
	return m.ApplyCFProtect(ctx, zoneID)
}

// SetCFAttack turns Cloudflare's Under Attack mode on or off: every visitor
// passes a check first.
func (m *Manager) SetCFAttack(ctx context.Context, zoneID string, on bool) error {
	c, err := m.cfAPI()
	if err != nil {
		return err
	}
	m.cfRulesMu.Lock()
	defer m.cfRulesMu.Unlock()
	st := m.CFProtectState(zoneID)
	const name = "security_level"
	level := "under_attack"
	if on {
		now, err := c.ZoneSetting(ctx, zoneID, name)
		if err != nil {
			return needPerm(err, permSettings)
		}
		if st.Prev == nil {
			st.Prev = map[string]string{}
		}
		if now != level {
			st.Prev[name] = now
		}
	} else if level = st.Prev[name]; level == "" {
		level = "medium"
	}
	if err := c.SetZoneSetting(ctx, zoneID, name, level); err != nil {
		return needPerm(err, permSettings)
	}
	if !on {
		delete(st.Prev, name)
	}
	st.Attack = on
	return m.saveProtectState(zoneID, st)
}

// PurgeCF empties Cloudflare's cache for a domain.
func (m *Manager) PurgeCF(ctx context.Context, zoneID string) error {
	c, err := m.cfAPI()
	if err != nil {
		return err
	}
	return needPerm(c.PurgeCache(ctx, zoneID), permPurge)
}

func needPerm(err error, perm string) error {
	if cloudflare.NoPermission(err) {
		return fmt.Errorf("tokenului îi lipsește permisiunea %s", perm)
	}
	return err
}

// fixSSLMode makes Cloudflare talk HTTPS with this server. With "flexible"
// it uses HTTP, and a site that sends visitors to HTTPS would do so forever.
// The setting is for the whole domain, so it is left alone while other
// servers are behind the proxy too: they may have no HTTPS.
func (m *Manager) fixSSLMode(ctx context.Context, c CFAPI, zone string) error {
	mode, err := c.ZoneSetting(ctx, zone, "ssl")
	if err != nil {
		return needPerm(err, permSettings)
	}
	if mode != "off" && mode != "flexible" {
		return nil
	}
	recs, err := c.ListRecords(ctx, zone)
	if err != nil {
		return err
	}
	ip := net.ParseIP(m.PublicIP())
	for _, r := range recs {
		if r.Proxied && isAddr(r.Type) && !m.leadsHere(r, recs, ip) {
			return fmt.Errorf("modul SSL din Cloudflare e „%s”, care poate duce la redirecționări fără sfârșit, dar %s e pe alt server: alege „Full” în Cloudflare (SSL/TLS) după ce verifici că acel server are HTTPS", mode, r.Name)
		}
	}
	return needPerm(c.SetZoneSetting(ctx, zone, "ssl", "full"), permSettings)
}

// leadsHere reports whether a record leads to this server, itself or through
// other names of the zone.
func (m *Manager) leadsHere(r cloudflare.Record, recs []cloudflare.Record, ip net.IP) bool {
	for range 5 {
		if r.Type != "CNAME" {
			return ip != nil && net.ParseIP(r.Content).Equal(ip)
		}
		i := slices.IndexFunc(recs, func(o cloudflare.Record) bool { return o.Name == r.Content && isAddr(o.Type) })
		if i < 0 {
			return false
		}
		r = recs[i]
	}
	return false
}

// CFPanelZones are the domains of the account that sites here use.
func (m *Manager) CFPanelZones(ctx context.Context) ([]string, error) {
	c, err := m.cfAPI()
	if err != nil {
		return nil, err
	}
	list, err := c.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, z := range list {
		if s := m.zoneState(z); s.Linked {
			out = append(out, z.ID)
		}
	}
	return out, nil
}
