// Package validate holds the input checks for everything that ends up in a
// file path, a web server config file or an SQL identifier.
package validate

import (
	"errors"
	"regexp"
	"strings"
)

var (
	labelRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	identRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)
	ErrDomain = errors.New("domeniu invalid")
	ErrIdent  = errors.New("nume invalid: litere mici, cifre și _, începe cu literă, max 16 caractere")
)

// Domain normalises and checks a hostname such as example.com. It rejects
// IPs, wildcards, trailing dots and anything a config file could misread.
func Domain(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(s))
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return "", ErrDomain
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return "", ErrDomain
		}
	}
	tld := labels[len(labels)-1]
	if tld[0] >= '0' && tld[0] <= '9' {
		return "", ErrDomain // looks like an IP
	}
	return d, nil
}

// Ident checks a MariaDB database or user suffix.
func Ident(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !identRe.MatchString(s) {
		return "", ErrIdent
	}
	return s, nil
}

// SiteSlug derives a short identifier from a domain for DB prefixes and
// OLS names: example.com -> example_com, trimmed to 12 chars.
func SiteSlug(domain string) string {
	var b strings.Builder
	for _, r := range domain {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	s := b.String()
	if s[0] >= '0' && s[0] <= '9' {
		s = "s" + s
	}
	if len(s) > 12 {
		s = s[:12]
	}
	return strings.TrimRight(s, "_")
}
