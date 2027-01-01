package ols

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/validate"
)

// Redirect sends the visitors of a domain to another address.
type Redirect struct {
	To   string // from CheckRedirect; "" = none
	Code int    // 301 or 302
	// KeepPath adds the visitor's path and query to To; otherwise every
	// page leads to exactly To.
	KeepPath bool
}

// redirectRe is what CheckRedirect lets through. Nothing in it can end the
// rewrite rule's line or argument.
var redirectRe = regexp.MustCompile(`^https?://[a-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9\-._~:/?#@!$&'()*+,;=%]*$`)

var badPercent = regexp.MustCompile(`%([^0-9A-Fa-f]|[0-9A-Fa-f][^0-9A-Fa-f]|.?$)`)

// CheckRedirect brings a typed address to its usual form: https:// when it has
// no scheme, a path, and only characters that may be in a Location header.
func CheckRedirect(s string, keepPath bool) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("scrie adresa spre care redirecționezi")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	if len(s) > 2000 {
		return "", errors.New("adresa e prea lungă: maximum 2000 de caractere")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("adresa nu e validă: trebuie să înceapă cu https:// sau http://")
	}
	if u.User != nil {
		return "", errors.New("adresa nu poate conține utilizator sau parolă")
	}
	host, err := validate.Domain(u.Hostname())
	if err != nil {
		return "", errors.New("domeniul din adresă nu e valid (unul cu diacritice se scrie în forma xn--…)")
	}
	if p := u.Port(); p != "" {
		host += ":" + p
	}
	// The rest as it was typed: only what an address cannot hold is encoded.
	rest := ""
	if i := strings.IndexAny(s[strings.Index(s, "://")+3:], "/?#"); i >= 0 {
		rest = s[strings.Index(s, "://")+3+i:]
	}
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	var b strings.Builder
	for i := 0; i < len(rest); i++ {
		if c := rest[i]; c <= ' ' || c >= 0x7f || strings.IndexByte("\"<>\\^`{|}[]", c) >= 0 {
			const hex = "0123456789ABCDEF"
			b.Write([]byte{'%', hex[c>>4], hex[c&15]})
		} else {
			b.WriteByte(c)
		}
	}
	to := u.Scheme + "://" + host + b.String()
	if !redirectRe.MatchString(to) || badPercent.MatchString(to) {
		return "", errors.New("adresa are caractere care nu sunt permise")
	}
	if keepPath && strings.Contains(to, "#") {
		return "", errors.New("când păstrezi pagina cerută, adresa nu poate avea #")
	}
	return to, nil
}

// Rules are the rewrite rules of the redirect.
//
// In a rule's target $ and % start a reference, and OLS decodes the path
// once more, but not what follows it. NE: To is encoded already.
func (r Redirect) Rules() string {
	path, rest := r.To, ""
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path, rest = path[:i], path[i:]
	}
	esc := func(s, percent string) string {
		return strings.NewReplacer("$", `\$`, "%", percent).Replace(s)
	}
	path, rest = esc(path, `\%25`), esc(rest, `\%`)
	code := "302"
	if r.Code == 301 {
		code = "301"
	}
	const acme = "RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\n"
	out := ""
	if r.KeepPath {
		// The path as the browser sent it: REQUEST_URI is decoded.
		out = acme + `RewriteCond %{THE_REQUEST} ^[A-Z]+\ (/[^\ ?]*)` + "\n" +
			"RewriteRule ^ " + strings.TrimSuffix(path, "/") + "%1" + rest + " [R=" + code + ",NE,QSA,L]\n"
	}
	if !strings.Contains(rest, "?") {
		rest = "?" + rest // without it the visitor's query would be added
	}
	return out + acme + "RewriteRule ^ " + path + rest + " [R=" + code + ",NE,L]"
}

// selfHost is the redirect's host when a wildcard would bring its visitors
// back here ("" = it would not).
func (s Site) selfHost() string {
	u, err := url.Parse(s.Redirect.To)
	if err != nil || !s.Wildcard || !strings.HasSuffix(u.Hostname(), "."+s.Domain) {
		return ""
	}
	return u.Hostname()
}

// RedirectRules are the redirect's rules, without an endless loop.
func (s Site) RedirectRules() string {
	r := s.Redirect.Rules()
	if h := s.selfHost(); h != "" {
		r = "RewriteCond %{HTTP_HOST} ^" + strings.ReplaceAll(h, ".", `\.`) + "(:[0-9]+)?$ [NC]\n" +
			"RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\nRewriteRule ^ - [R=404,L]\n" + r
	}
	return r
}
