package sites

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Search engines ask the owner of a site to prove it by publishing a key: a
// DNS record, a tag in the home page or a file. People paste what they got,
// and the panel puts it where that kind of key belongs.

// SearchEngine is a service that asks for a key.
type SearchEngine struct {
	ID, Name string
	Also     string // other search engines it feeds
	Console  string // where the key comes from
	Example  string
	Meta     string // name of its tag
}

// SearchEngines are the ones offered, by how much they are used here.
var SearchEngines = []SearchEngine{
	{"google", "Google", "", "https://search.google.com/search-console/welcome", "google-site-verification=…", "google-site-verification"},
	{"bing", "Bing", "Yahoo și DuckDuckGo folosesc și rezultatele lui", "https://www.bing.com/webmasters", `<meta name="msvalidate.01" content="…" />`, "msvalidate.01"},
	{"yandex", "Yandex", "", "https://webmaster.yandex.com/sites/add/", "yandex-verification: …", "yandex-verification"},
	{"baidu", "Baidu", "", "https://ziyuan.baidu.com/site/siteadd", `<meta name="baidu-site-verification" content="…" />`, "baidu-site-verification"},
	{"naver", "Naver", "", "https://searchadvisor.naver.com/console/board", `<meta name="naver-site-verification" content="…" />`, "naver-site-verification"},
}

func engine(id string) *SearchEngine {
	for i := range SearchEngines {
		if SearchEngines[i].ID == id {
			return &SearchEngines[i]
		}
	}
	return nil
}

const keyChars = `[A-Za-z0-9_+/=.-]{6,128}`

var (
	keyRe        = regexp.MustCompile(`^` + keyChars + `$`)
	metaTagRe    = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	metaAttrRe   = regexp.MustCompile(`(?is)\b(name|content)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)`)
	googleTXTRe  = regexp.MustCompile(`google-site-verification=(` + keyChars + `)`)
	googleFileRe = regexp.MustCompile(`\b(google[0-9a-f]{8,40}\.html)\b`)
	bingCodeRe   = regexp.MustCompile(`\b[0-9A-Fa-f]{32}\b`)
	yandexRe     = regexp.MustCompile(`(?:yandex-verification: ?|Verification: ?|yandex_)([0-9a-f]{8,40})\b`)
	yandexCodeRe = regexp.MustCompile(`^[0-9a-f]{8,40}$`)
	headRe       = regexp.MustCompile(`(?i)<head(\s[^>]*)?>`)
)

// metaTags are the name/content pairs of a page's (or a pasted) meta tags.
func metaTags(s string) [][2]string {
	var out [][2]string
	for _, tag := range metaTagRe.FindAllString(s, -1) {
		var t [2]string
		for _, a := range metaAttrRe.FindAllStringSubmatch(tag, -1) {
			v := strings.TrimSpace(html.UnescapeString(strings.Trim(a[2], `"'`)))
			if strings.EqualFold(a[1], "name") {
				t[0] = strings.ToLower(v)
			} else {
				t[1] = v
			}
		}
		out = append(out, t)
	}
	return out
}

func bingFile(code string) store.SiteKey {
	return store.SiteKey{Kind: "file", Name: "BingSiteAuth.xml", Value: "<?xml version=\"1.0\"?>\n<users>\n\t<user>" + strings.ToUpper(code) + "</user>\n</users>\n"}
}

// parseKey recognises what the person pasted. ownDNS: the panel can write
// the domain's DNS.
func parseKey(e *SearchEngine, domain, in string, ownDNS bool) (store.SiteKey, error) {
	in = strings.TrimSpace(in)
	var k store.SiteKey
	if in == "" || len(in) > 4096 {
		return k, errors.New("lipește cheia primită de la " + e.Name)
	}
	if strings.Contains(strings.ToLower(in), "<meta") {
		for _, t := range metaTags(in) {
			if t[0] == e.Meta && keyRe.MatchString(t[1]) {
				if e.ID != "yandex" {
					return store.SiteKey{Kind: "meta", Name: e.Meta, Value: t[1]}, nil
				}
				in = t[1] // one code for every method: the best is chosen below
			}
			for _, o := range SearchEngines {
				if o.Meta == t[0] && o.ID != e.ID {
					return k, fmt.Errorf("aceasta e cheia pentru %s, nu pentru %s", o.Name, e.Name)
				}
			}
		}
	}
	switch e.ID {
	case "google":
		if m := googleTXTRe.FindStringSubmatch(in); m != nil {
			return store.SiteKey{Kind: "txt", Name: domain, Value: m[0]}, nil
		}
		if m := googleFileRe.FindString(in); m != "" {
			return store.SiteKey{Kind: "file", Name: m, Value: "google-site-verification: " + m}, nil
		}
		// The code differs from one method to the other, so a bare one
		// doesn't say where it goes.
		return k, errors.New("lipește tot textul de la Google: „google-site-verification=…” (DNS), eticheta <meta …> sau numele fișierului google….html")
	case "bing":
		code := bingCodeRe.FindString(in)
		if code == "" {
			break
		}
		if strings.Contains(strings.ToLower(in), "verify.bing.com") {
			return store.SiteKey{Kind: "cname", Name: strings.ToLower(code) + "." + domain, Value: "verify.bing.com"}, nil
		}
		if strings.Contains(in, "<user") {
			return bingFile(code), nil
		}
		return store.SiteKey{Kind: "meta", Name: e.Meta, Value: strings.ToUpper(code)}, nil
	case "yandex":
		code := ""
		if m := yandexRe.FindStringSubmatch(in); m != nil {
			code = m[1]
		} else if yandexCodeRe.MatchString(in) {
			code = in
		} else {
			break
		}
		if ownDNS {
			return store.SiteKey{Kind: "txt", Name: domain, Value: "yandex-verification: " + code}, nil
		}
		return store.SiteKey{Kind: "file", Name: "yandex_" + code + ".html", Value: "<html>\n    <head>\n        <meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\">\n    </head>\n    <body>Verification: " + code + "</body>\n</html>\n"}, nil
	default:
		if keyRe.MatchString(in) && !strings.HasSuffix(in, ".html") {
			return store.SiteKey{Kind: "meta", Name: e.Meta, Value: in}, nil
		}
	}
	return k, fmt.Errorf("cheia nu arată ca una de la %s; de exemplu: %s", e.Name, e.Example)
}

// OwnDNS reports whether the panel writes the DNS of a site's domain.
func (m *Manager) OwnDNS(site *store.Site) bool {
	if site.CFZone != "" {
		return true
	}
	if m.LocalDNS == nil {
		return false
	}
	local, _ := m.Store.LocalDNS()
	_, ok := local[site.ID]
	return ok
}

// AddSiteKey publishes a search engine's key and says where.
func (m *Manager) AddSiteKey(ctx context.Context, siteID int64, engineID, in string) (string, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return "", err
	}
	e := engine(engineID)
	if e == nil {
		return "", errors.New("motor de căutare necunoscut")
	}
	k, err := parseKey(e, site.Domain, in, m.OwnDNS(site))
	if err != nil {
		return "", err
	}
	if k.Kind == "meta" && e.ID == "bing" && !site.IsProxied() && m.tagPlace(site) == "" {
		k = bingFile(k.Value) // the same code, for a page we can't write in
	}
	k.SiteID, k.Engine = siteID, e.ID
	if err := m.Store.AddSiteKey(&k); err != nil {
		return "", err
	}
	if err := m.putKey(ctx, site, &k); err != nil {
		if e := m.Store.DeleteSiteKey(siteID, k.ID); e != nil {
			log.Printf("cheie %s: %v", site.Domain, e)
		}
		return "", err
	}
	msg := "Cheia pentru " + e.Name + " a fost adăugată"
	if (k.Kind == "txt" || k.Kind == "cname") && !m.OwnDNS(site) {
		return msg + ". Pune acum înregistrarea la furnizorul DNS al domeniului", nil
	}
	if p := m.lookForKey(ctx, site, &k); p != "" {
		return msg + ", dar încă nu se vede: " + p, m.Store.SetSiteKeyCheck(siteID, k.ID, p)
	}
	return msg + " și se vede. Apasă acum pe Verifică la " + e.Name, m.Store.SetSiteKeyCheck(siteID, k.ID, "")
}

func (m *Manager) siteKey(siteID, id int64) (*store.Site, *store.SiteKey, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, nil, err
	}
	keys, err := m.Store.SiteKeys(siteID)
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(keys, func(k store.SiteKey) bool { return k.ID == id })
	if i < 0 {
		return nil, nil, store.ErrNotFound
	}
	return site, &keys[i], nil
}

// CheckSiteKey looks for a key and puts it back when it is gone: a new theme,
// an import or a new index.html may have dropped it.
func (m *Manager) CheckSiteKey(ctx context.Context, siteID, id int64) (string, error) {
	site, k, err := m.siteKey(siteID, id)
	if err != nil {
		return "", err
	}
	p := m.lookForKey(ctx, site, k)
	back := ""
	if p != "" && (k.Kind == "meta" || k.Kind == "file" || m.OwnDNS(site)) {
		if err := m.putKey(ctx, site, k); err != nil {
			return "", errors.Join(m.Store.SetSiteKeyCheck(siteID, id, err.Error()), err)
		}
		if p = m.lookForKey(ctx, site, k); p == "" {
			back = " (lipsea și a fost pusă la loc)"
		}
	}
	if err := m.Store.SetSiteKeyCheck(siteID, id, p); err != nil {
		return "", err
	}
	if p != "" {
		return "", errors.New("cheia nu se vede: " + p)
	}
	return "Cheia se vede" + back, nil
}

// DeleteSiteKey takes a key off the site.
func (m *Manager) DeleteSiteKey(ctx context.Context, siteID, id int64) error {
	site, k, err := m.siteKey(siteID, id)
	if err != nil {
		return err
	}
	if k.Kind == "txt" || k.Kind == "cname" {
		if k.Made {
			rec, err := m.keyRecord(site, k)
			if err != nil {
				return err
			}
			if rec != nil {
				if err := m.DeleteDNSRecord(ctx, siteID, rec.ID); err != nil {
					return err
				}
			}
		}
		return m.Store.DeleteSiteKey(siteID, id)
	}
	if err := m.Store.DeleteSiteKey(siteID, id); err != nil {
		return err
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	if k.Kind == "file" {
		p := path.Join(site.WebRoot(), k.Name)
		if b, err := fm.ReadText(p); err != nil || b != k.Value {
			return nil // gone, or somebody else's by now
		}
		return fm.RemoveOne(p)
	}
	if m.tagPlace(site) == "index.html" {
		p := path.Join(site.WebRoot(), "index.html")
		b, err := fm.ReadText(p)
		if err != nil {
			return err
		}
		if n := strings.Replace(b, keyTag(k)+"\n", "", 1); n != b {
			return fm.WriteText(p, n)
		}
		return nil
	}
	return m.writeKeyPlugin(site, fm)
}

func trimTXT(s string) string { return strings.Trim(s, `"`) }

// keyRecord is the DNS record of a key among the site's.
func (m *Manager) keyRecord(site *store.Site, k *store.SiteKey) (*store.DNSRecord, error) {
	recs, err := m.Store.DNSRecords(site.ID)
	if err != nil {
		return nil, err
	}
	for i, r := range recs {
		if strings.EqualFold(r.Type, k.Kind) && r.Name == k.Name && trimTXT(r.Content) == k.Value {
			return &recs[i], nil
		}
	}
	return nil, nil
}

// putKey publishes a key.
func (m *Manager) putKey(ctx context.Context, site *store.Site, k *store.SiteKey) error {
	if k.Kind == "txt" || k.Kind == "cname" {
		if !m.OwnDNS(site) {
			return nil // the owner does it
		}
		if rec, err := m.keyRecord(site, k); err != nil || rec != nil {
			return err
		}
		if err := m.AddDNSRecord(ctx, site.ID, dnszone.Record{Name: k.Name, Type: strings.ToUpper(k.Kind), Content: k.Value}); err != nil {
			return err
		}
		k.Made = true
		return m.Store.SetSiteKeyMade(site.ID, k.ID)
	}
	if site.IsProxied() {
		return errors.New("site-ul e servit de o aplicație, deci panelul nu poate scrie în paginile ei: alege la motorul de căutare varianta DNS și lipește textul de acolo")
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	defer m.purgeLogged(site)
	if k.Kind == "file" {
		p := path.Join(site.WebRoot(), k.Name)
		if b, err := fm.ReadText(p); err == nil && b != k.Value {
			return fmt.Errorf("%s există deja, cu alt conținut", k.Name)
		}
		return fm.WriteText(p, k.Value)
	}
	switch m.tagPlace(site) {
	case "wordpress":
		return m.writeKeyPlugin(site, fm)
	case "index.html":
		p := path.Join(site.WebRoot(), "index.html")
		b, err := fm.ReadText(p)
		if err != nil {
			return err
		}
		if strings.Contains(b, keyTag(k)) {
			return nil
		}
		at := headRe.FindStringIndex(b)
		if at == nil {
			return errors.New("index.html nu are <head>, deci eticheta nu are unde să stea: alege varianta DNS")
		}
		return fm.WriteText(p, b[:at[1]]+keyTag(k)+"\n"+b[at[1]:])
	}
	return errors.New("panelul poate pune eticheta doar în WordPress sau într-un index.html: alege varianta DNS sau adaugă eticheta în codul site-ului")
}

// tagPlace is where a tag for the home page goes: "wordpress",
// "index.html" or "" (nowhere).
func (m *Manager) tagPlace(site *store.Site) string {
	if site.IsProxied() {
		return ""
	}
	if m.wordPressIn(site, site.DocRoot()) {
		return "wordpress"
	}
	dir := filepath.Join(m.OLS.SiteRoot(site.Domain), site.WebRoot())
	if _, err := os.Stat(filepath.Join(dir, "index.php")); err == nil && site.Kind == "php" {
		return ""
	}
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err != nil {
		return ""
	}
	return "index.html"
}

func keyTag(k *store.SiteKey) string {
	return `<meta name="` + k.Name + `" content="` + k.Value + `">`
}

// writeKeyPlugin writes the WordPress must-use plugin with the site's tags,
// which no theme or update removes.
func (m *Manager) writeKeyPlugin(site *store.Site, fm *files.FM) error {
	dir := path.Join(site.DocRoot(), "wp-content", "mu-plugins")
	p := path.Join(dir, "hpanel-verificare.php")
	keys, err := m.Store.SiteKeys(site.ID)
	if err != nil {
		return err
	}
	var tags strings.Builder
	for _, k := range keys {
		// Checked when it was added; it goes into PHP code.
		if k.Kind == "meta" && keyRe.MatchString(k.Value) && keyRe.MatchString(k.Name) {
			tags.WriteString("\techo '" + keyTag(&k) + "', \"\\n\";\n")
		}
	}
	if tags.Len() == 0 {
		if err := fm.RemoveOne(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := fm.Mkdir(dir); err != nil {
		return err
	}
	return fm.WriteText(p, `<?php
/*
Plugin Name: hpanel: confirmarea domeniului
Description: Etichetele cerute de motoarele de căutare. Scris de panel: se schimbă din pagina site-ului, Prezentare.
*/
defined( 'ABSPATH' ) || exit;
add_action( 'wp_head', function () {
	if ( ! is_front_page() && ! is_home() ) {
		return;
	}
`+tags.String()+`}, 1 );
`)
}

// lookForKey looks for a key as a search engine would and says what is wrong
// ("" = it is there). The site is asked on this server, whatever DNS says.
func (m *Manager) lookForKey(ctx context.Context, site *store.Site, k *store.SiteKey) string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	switch k.Kind {
	case "txt":
		look := net.DefaultResolver.LookupTXT
		if m.ResolveTXT != nil {
			look = m.ResolveTXT
		}
		list, err := look(ctx, k.Name)
		if err == nil && slices.Contains(list, k.Value) {
			return ""
		}
		return "înregistrarea TXT nu a ajuns încă în DNS; poate dura de la câteva minute la câteva ore"
	case "cname":
		c, err := net.DefaultResolver.LookupCNAME(ctx, k.Name)
		if err == nil && strings.EqualFold(strings.TrimSuffix(c, "."), k.Value) {
			return ""
		}
		return "înregistrarea CNAME nu a ajuns încă în DNS; poate dura de la câteva minute la câteva ore"
	}
	if site.Stopped() {
		return "site-ul e oprit"
	}
	p := "/"
	if k.Kind == "file" {
		p += k.Name
	}
	last := ""
	for i := range 4 { // PHP notices a changed file after a few seconds
		if i > 0 {
			select {
			case <-ctx.Done():
				return last
			case <-time.After(time.Second):
			}
		}
		body, err := m.homeGet(ctx, site, p)
		if err != nil {
			last = err.Error()
			continue
		}
		if k.Kind == "file" {
			if strings.TrimSpace(body) == strings.TrimSpace(k.Value) {
				return ""
			}
			last = p + " răspunde cu alt conținut"
			continue
		}
		if slices.Contains(metaTags(body), [2]string{k.Name, k.Value}) {
			return ""
		}
		last = "prima pagină nu conține eticheta"
	}
	return last
}

// homeGet loads a page of the site's domain, following redirects between
// http and https, and to www and back.
func (m *Manager) homeGet(ctx context.Context, site *store.Site, p string) (string, error) {
	scheme := "http"
	if site.SSL || m.SharedCert(site.Domain) != "" {
		scheme = "https"
	}
	u := &url.URL{Scheme: scheme, Host: site.Domain, Path: p}
	for range 4 {
		resp, body, _, err := m.webGet(ctx, u.String(), http.Header{"Cache-Control": {"no-cache"}})
		if err != nil {
			return "", err
		}
		if resp.StatusCode < 300 {
			return string(body), nil
		}
		if resp.StatusCode >= 400 {
			return "", fmt.Errorf("%s răspunde cu HTTP %d", u, resp.StatusCode)
		}
		next, err := u.Parse(resp.Header.Get("Location"))
		if err != nil {
			return "", err
		}
		if next.Host != site.Domain && next.Host != "www."+site.Domain {
			return "", fmt.Errorf("site-ul trimite la %s", next)
		}
		u = next
	}
	return "", errors.New("prea multe redirecționări")
}
