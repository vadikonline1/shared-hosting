// Package outmail controls the mail that hosted sites send themselves
// (PHP mail(), cron jobs, SMTP to 127.0.0.1): per-site limits that Exim
// enforces, and the Exim queue where a quarantined site's mail is held.
//
// Exim reads <mail dir>/outsites on every message (no reload). A line is
//
//	<key>: site=<slug> gen=<n> q=<0|1> hour=<n> day=<n> rcpt=<n> tday=<n> trans=<a@b,c@d>
//
// where key is the site's Linux user (sendmail called by its PHP or cron)
// or its domain (sender address of mail from the shared sites user or from
// SMTP on 127.0.0.1). Limits of 0 mean "no limit". Mail over a limit, mail
// that rspamd would reject and all mail of a site with q=1 is frozen in the
// queue with an X-HPanel-Hold header; the panel finds it there, puts the
// site in quarantine and lets the admin deliver or delete it.
package outmail

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Limits are the effective numbers for one site (0 = no limit).
type Limits struct {
	PerHour, PerDay, MaxRcpt, TransDay int
}

// Entry is one site in the outsites file.
type Entry struct {
	Slug        string
	User        string // Linux user of the site ("" = shared user)
	Domain      string
	Gen         int
	Quarantined bool
	Limits
	TransSenders []string
}

var (
	slugRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	addrRe   = regexp.MustCompile(`^[a-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// ParseSenders checks a list of transactional sender addresses (commas,
// spaces or new lines) and returns them in lower case, without duplicates.
func ParseSenders(s string) ([]string, error) {
	f := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	seen := map[string]bool{}
	var out []string
	for _, a := range f {
		if !addrRe.MatchString(a) || strings.Contains(a, "..") {
			return nil, fmt.Errorf("adresă invalidă: %q", a)
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("cel mult 50 de adrese")
	}
	return out, nil
}

func (e Entry) value() string {
	q := 0
	if e.Quarantined {
		q = 1
	}
	v := fmt.Sprintf("site=%s gen=%d q=%d hour=%d day=%d rcpt=%d tday=%d", e.Slug, e.Gen, q, e.PerHour, e.PerDay, e.MaxRcpt, e.TransDay)
	if len(e.TransSenders) > 0 {
		v += " trans=" + strings.Join(e.TransSenders, ",")
	}
	return v
}

// Render builds the outsites file.
func Render(entries []Entry) ([]byte, error) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Slug < entries[j].Slug })
	var b bytes.Buffer
	b.WriteString("# hpanel: limite pentru e-mailul trimis de site-uri (scris de panel)\n")
	for _, e := range entries {
		if !slugRe.MatchString(e.Slug) || !domainRe.MatchString(e.Domain) || (e.User != "" && !userRe.MatchString(e.User)) {
			return nil, fmt.Errorf("site invalid: %q %q %q", e.Slug, e.Domain, e.User)
		}
		for _, n := range []int{e.PerHour, e.PerDay, e.MaxRcpt, e.TransDay, e.Gen} {
			if n < 0 {
				return nil, fmt.Errorf("%s: limită negativă", e.Domain)
			}
		}
		for _, a := range e.TransSenders {
			if !addrRe.MatchString(a) {
				return nil, fmt.Errorf("%s: adresă invalidă %q", e.Domain, a)
			}
		}
		v := e.value()
		if e.User != "" {
			fmt.Fprintf(&b, "%s: %s\n", e.User, v)
		}
		fmt.Fprintf(&b, "%s: %s\n", e.Domain, v)
	}
	return b.Bytes(), nil
}

// WriteNoAuth writes dir/noauth_to: who gets mail that local programs (PHP
// mail(), cron, SMTP on 127.0.0.1) send without a login. That is the
// administrator, or everyone if open.
func WriteNoAuth(dir, admin string, open bool) error {
	b := "# hpanel: cine primeste e-mail trimis de pe server fara autentificare (scris de panel)\n"
	if open {
		b += "all:\n"
	} else if a := strings.ToLower(admin); addrRe.MatchString(a) {
		b += a + ":\n"
	}
	return replace(dir, "noauth_to", []byte(b))
}

// Write replaces dir/outsites atomically (0640, read by Exim's group).
func Write(dir string, entries []Entry) error {
	b, err := Render(entries)
	if err != nil {
		return err
	}
	return replace(dir, "outsites", b)
}

func replace(dir, name string, b []byte) error {
	path := filepath.Join(dir, name)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return nil
	}
	tmp, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
