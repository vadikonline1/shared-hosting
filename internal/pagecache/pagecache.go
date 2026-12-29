// Package pagecache is the page cache of the PHP sites: OpenLiteSpeed keeps
// finished pages and answers from them without starting PHP.
//
// A page may only be shared when it is the same for everybody. Two checks
// decide, and both must agree: the web server's rules (Rules) look at the
// request, a PHP file that runs before the application (Prepend) at the
// answer. What the rules turn away never sees a kept page either.
package pagecache

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Config is what a site chose. The zero value is "off".
type Config struct {
	On bool `json:"on,omitempty"`
	// TTL is how long a page is kept, in seconds.
	TTL int `json:"ttl,omitempty"`
	// Exclude are paths that are never kept, with everything under them.
	Exclude []string `json:"exclude,omitempty"`
	// Cookies that do not change the page: "name" or "prefix*".
	Cookies []string `json:"cookies,omitempty"`
}

// TTLs are the choices, in seconds. WordPress puts one-day tokens in its
// pages, so none comes close to that.
var TTLs = []int{60, 300, 600, 1800, 3600, 6 * 3600}

// TTLName is a duration in words.
func TTLName(s int) string {
	switch {
	case s == 60:
		return "1 minut"
	case s < 3600:
		return fmt.Sprintf("%d minute", s/60)
	case s == 3600:
		return "1 oră"
	}
	return fmt.Sprintf("%d ore", s/3600)
}

const (
	// DefaultTTL is for sites that only empty the cache when a form is sent.
	DefaultTTL = 300
	// DefaultTTLWordPress: every change empties the cache.
	DefaultTTLWordPress = 3600
	// Stale pages are served while one request makes the new one, so that a
	// busy page never reaches PHP many times at once.
	Stale = 30

	maxExclude = 50
	maxCookies = 50
)

var (
	cookieRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}\*?$`)
	excludeRe = regexp.MustCompile(`^/[^\x00-\x20\x7f?#"<>\\^|{}]{0,200}$`)
)

// Parse reads a saved configuration; what cannot be read is "off".
func Parse(s string) Config {
	var c Config
	if s == "" || json.Unmarshal([]byte(s), &c) != nil || c.Check() != nil {
		return Config{}
	}
	return c
}

func (c Config) String() string {
	b, _ := json.Marshal(c)
	return string(b)
}

// Check refuses values that must not reach the web server's configuration.
func (c Config) Check() error {
	if c.On && !slices.Contains(TTLs, c.TTL) {
		return errors.New("durată invalidă")
	}
	if len(c.Exclude) > maxExclude || len(c.Cookies) > maxCookies {
		return errors.New("prea multe excepții")
	}
	for _, p := range c.Exclude {
		if !excludeRe.MatchString(p) {
			return fmt.Errorf("adresă invalidă: %q (scrie doar calea, de exemplu /cos)", p)
		}
	}
	for _, n := range c.Cookies {
		if !cookieRe.MatchString(n) || strings.HasPrefix(n, "*") {
			return fmt.Errorf("nume de cookie invalid: %q", n)
		}
		if personal(n) {
			return fmt.Errorf("cookie-ul %q ține de autentificare, sesiune sau coș: paginile lui nu pot fi comune", n)
		}
	}
	return nil
}

// personal cookies identify a visitor: ignoring one would show a visitor's
// page to others.
func personal(name string) bool {
	if n, ok := strings.CutSuffix(name, "*"); ok && len(n) < 3 {
		return true
	}
	n := strings.ToLower(name)
	for _, p := range []string{"sess", "auth", "logged", "login", "token", "cart", "wordpress_", "wp-postpass", "wp_postpass", "remember", "user", "csrf", "xsrf"} {
		if strings.Contains(n, p) {
			return true
		}
	}
	for _, p := range []string{"sid", "wp-*", "wp_*", "wordpress*"} {
		if n == p {
			return true
		}
	}
	return false
}

// CleanPath takes an address as people paste it and returns its path.
func CleanPath(s string) string {
	s = strings.TrimSpace(s)
	if u, err := url.Parse(s); err == nil {
		s = u.Path // decoded, as the web server compares it
		if u.Scheme != "" && s == "" {
			s = "/"
		}
	}
	if s != "" && !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return strings.TrimSuffix(s, "*")
}

// Lines splits a form's text area.
func Lines(s string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ';' }) {
		if l = strings.TrimSpace(l); l != "" && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// Cookies that only scripts in the visitor's browser use: statistics,
// advertising and Cloudflare. A name stands for all that begin with it.
var harmless = []string{
	"_ga", "_gid", "_gcl_", "_dc_gtm_", "_fbp", "_fbc", "_hj", "_clck", "_clsk", "_uetsid", "_uetvid", "_ym_", "_pk_", "_ttp", "_tt_", "_pin_unauth",
	"_scid", "_hp2_", "__utm", "__cf", "_cfuvid", "cf_clearance", "cf_chl_", "__gads", "__gpi", "__hs", "hubspotutk", "ajs_", "intercom-", "optimizely",
	"sbjs_", "tk_ai", "tk_or", "tk_r3d", "tk_lr", "tk_tc", "yandexuid", "wordpress_test_cookie",
}

// Answers to a cookie banner. A page made for one may already have the
// scripts the visitor agreed to: such a visitor gets kept pages, but their
// own is never kept for others.
var consent = []string{
	"CookieConsent", "cookieconsent_", "cookie_notice_accepted", "cookieyes", "cookielawinfo", "viewed_cookie_policy", "cmplz_", "moove_gdpr",
	"borlabs-cookie", "euconsent", "OptanonConsent", "OptanonAlertBoxClosed", "cc_cookie", "gdpr", "hu-consent", "real_cookie_banner",
}

func alternatives(prefixes, own []string) string {
	var out []string
	for _, p := range prefixes {
		out = append(out, regexp.QuoteMeta(p))
	}
	for _, n := range own {
		if p, ok := strings.CutSuffix(n, "*"); ok {
			out = append(out, regexp.QuoteMeta(p))
		} else {
			out = append(out, regexp.QuoteMeta(n)+"=")
		}
	}
	return strings.Join(out, "|")
}

// UnknownCookie matches a Cookie header with a cookie that may change the
// page (PCRE: Go has no lookahead).
func (c Config) UnknownCookie() string {
	return `(?:^|;)\s*(?!\s|;|(?:` + alternatives(append(slices.Clone(harmless), consent...), c.Cookies) + `))[^;\s]`
}

// PurgePath is where the panel answers with the order to empty the cache.
const PurgePath = "/.well-known/hpanel-cache/"

// headers that applications use to build addresses, but that are no part of
// the page's key: such a request must not leave its page to others.
var unkeyed = []string{"Authorization", "X-Forwarded-Host", "X-Forwarded-Server", "X-Forwarded-Port", "X-Forwarded-Scheme", "X-Forwarded-Prefix",
	"X-Forwarded-Ssl", "X-Host", "X-Original-URL", "X-Original-Host", "X-Rewrite-URL", "X-HTTP-Method-Override", "Forwarded", "Front-End-Https", "X-HPanel-Nocache"}

// Rules are the site's rewrite rules, before any other. HP_CACHE tells PHP
// whether the page may be kept; "vary" gives visitors that may see something
// else pages of their own, and "bypass" is never kept at all.
func (c Config) Rules() string {
	if !c.On {
		return ""
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w(`RewriteRule ^%s - [L]`, strings.ReplaceAll(PurgePath, ".", `\.`))
	w(`RewriteRule ^ - [E=HP_CACHE:1]`)
	vary := func(cond, name string) {
		w(`RewriteCond %s`, cond)
		w(`RewriteRule ^ - [E=Cache-Control:vary=%s]`, name)
	}
	vary(`%{HTTP:X-Forwarded-Proto} ^https$ [NC]`, "https")
	vary(`%{HTTP_USER_AGENT} (Mobile|Kindle|BlackBerry|Silk/|Opera\sMini|Opera\sMobi)`, "mobile")
	vary(`%{HTTP_USER_AGENT} (Android|iPad)`, "tablet")
	vary(`%{HTTP:Sec-CH-UA-Mobile} ^\?1`, "phone")
	for _, p := range c.Exclude {
		if p = strings.TrimRight(p, "/"); p == "" {
			w(`RewriteCond %%{REQUEST_URI} ^/+(index\.php)?$ [OR]`) // the first page
			continue
		}
		w(`RewriteCond %%{REQUEST_URI} ^%s(/|$) [OR]`, PathPattern(p))
	}
	w(`RewriteCond %%{HTTP_COOKIE} (?:^|;)\s*(?:%s)`, alternatives(consent, nil))
	w(`RewriteRule ^ - [E=HP_CACHE:0]`)
	w(`RewriteCond %%{HTTP:X-Forwarded-Proto} !^(https?)?$ [NC,OR]`)
	for _, h := range unkeyed {
		w(`RewriteCond %%{HTTP:%s} . [OR]`, h)
	}
	w(`RewriteCond %%{HTTP_COOKIE} %s [OR]`, c.UnknownCookie())
	w(`RewriteCond %%{REQUEST_METHOD} !^(GET|HEAD)$`)
	w(`RewriteRule ^ - [E=HP_CACHE:0,E=Cache-Control:no-cache,E=Cache-Control:vary=bypass]`)
	return b.String()
}

// PathPattern matches a path; what is not plainly harmless in a rewrite rule
// matches as "any character".
func PathPattern(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '/':
			b.WriteString("/+")
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
			b.WriteByte(c)
		default:
			b.WriteByte('.')
		}
	}
	return b.String()
}

//go:embed prepend.php
var prepend string

// Prepend is the PHP file that runs before the application. chain is the
// site's own auto_prepend_file ("" = none).
func (c Config) Prepend(chain string) (string, error) {
	out := strings.Replace(prepend, "0/*TTL*/", fmt.Sprint(c.TTL), 1)
	if chain == "" || strings.EqualFold(chain, "none") {
		return out, nil
	}
	if strings.ContainsAny(chain, "'\\\x00\r\n") {
		return "", fmt.Errorf("auto_prepend_file: cale neașteptată %q", chain)
	}
	return out + "\n// The site's own auto_prepend_file.\ninclude '" + chain + "';\n", nil
}

// Why explains the reason given by the PHP file, in the panel's words.
func Why(code string) string {
	return map[string]string{
		"rule":     "adresa e exceptată sau cererea nu e potrivită pentru cache",
		"stream":   "pagina e trimisă pe bucăți sau e foarte mare",
		"empty":    "pagina e goală",
		"status":   "site-ul nu răspunde cu 200",
		"error":    "PHP a dat o eroare",
		"app":      "aplicația a cerut să nu fie păstrată",
		"session":  "pagina pornește o sesiune PHP pentru fiecare vizitator",
		"cookie":   "pagina trimite un cookie fiecărui vizitator",
		"header":   "aplicația trimite Cache-Control sau Expires care interzic păstrarea",
		"vary":     "aplicația trimite pagini diferite după antetele vizitatorului (Vary)",
		"type":     "nu e o pagină HTML",
		"nonce":    "pagina are un cod de securitate unic (CSP nonce)",
		"encoding": "aplicația comprimă singură pagina",
	}[code]
}

// Usage is what a site keeps now.
type Usage struct {
	Pages int
	Bytes int64
}

func own(name string) bool { return strings.HasPrefix(name, ".cacheman") }

func walk(dir string, f func(path string, i fs.FileInfo)) error {
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // OLS removes pages too
			}
			return err
		}
		if !d.Type().IsRegular() || own(d.Name()) {
			return nil
		}
		if i, err := d.Info(); err == nil {
			f(p, i)
		}
		return nil
	})
	return err
}

// Size counts the kept pages in a site's directory.
func Size(dir string) (u Usage, err error) {
	err = walk(dir, func(_ string, i fs.FileInfo) {
		u.Pages++
		u.Bytes += i.Size()
	})
	return u, err
}

// Clean removes the pages written before a time (all of them for the zero
// time). OLS makes a page again when its file is gone.
func Clean(dir string, before time.Time) (n int, err error) {
	var errs error
	err = walk(dir, func(p string, i fs.FileInfo) {
		if !before.IsZero() && !i.ModTime().Before(before) {
			return
		}
		if e := os.Remove(p); e == nil {
			n++
		} else if !errors.Is(e, fs.ErrNotExist) && errs == nil {
			errs = e
		}
	})
	return n, errors.Join(err, errs)
}
