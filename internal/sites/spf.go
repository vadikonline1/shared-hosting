package sites

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/validate"
)

// SPFProvider is a well-known external sender a domain can authorize.
type SPFProvider struct {
	Key, Name, Include string
	// Lookups is about how many DNS lookups the include costs (nested
	// includes count too); SPF allows at most 10 in total.
	Lookups int
}

// SPFProviders are offered as checkboxes in the panel.
var SPFProviders = []SPFProvider{
	{"google", "Google Workspace (Gmail)", "_spf.google.com", 4},
	{"microsoft", "Microsoft 365 (Outlook)", "spf.protection.outlook.com", 2},
	{"mailchimp", "Mailchimp / Mandrill", "servers.mcsv.net", 1},
	{"sendgrid", "SendGrid", "sendgrid.net", 1},
}

// SPFMaxLookups is the RFC 7208 limit on DNS lookups for one SPF check.
const SPFMaxLookups = 10

// ErrSPFTooMany: the record would exceed the 10 lookups limit and receivers
// would treat it as an error (permerror), which hurts delivery.
var ErrSPFTooMany = errors.New("prea multe include-uri: SPF permite cel mult 10 interogări DNS")

// ParseSPFIncludes cleans a list of include domains (space, comma or newline
// separated, with or without the "include:" prefix).
func ParseSPFIncludes(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\r' || r == '\t' }) {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(f, "include:"), "."))
		if _, err := validate.Domain(strings.ReplaceAll(d, "_", "u")); err != nil {
			return nil, fmt.Errorf("include invalid %q", f)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

// SPFLookups estimates the DNS lookups of the record hpanel publishes:
// "mx" and "a:" cost one each, every include at least one.
func SPFLookups(includes []string) int {
	n := 2
	for _, inc := range includes {
		cost := 1
		for _, p := range SPFProviders {
			if p.Include == inc {
				cost = p.Lookups
			}
		}
		n += cost
	}
	return n
}

// BuildSPF makes the SPF TXT value for a domain whose mail leaves from host.
func BuildSPF(host, publicIP string, includes []string) string {
	spf := "v=spf1 mx a:" + host
	if ip := net.ParseIP(publicIP); ip != nil {
		if ip.To4() != nil {
			spf += " ip4:" + ip.String()
		} else {
			spf += " ip6:" + ip.String()
		}
	}
	for _, inc := range includes {
		spf += " include:" + inc
	}
	return spf + " ~all"
}

// SetSPFIncludes saves the extra senders of a site's SPF record and, with
// Cloudflare, publishes the new record right away.
func (m *Manager) SetSPFIncludes(siteID int64, raw string) error {
	if _, err := m.mailSite(siteID); err != nil {
		return err
	}
	incs, err := ParseSPFIncludes(raw)
	if err != nil {
		return err
	}
	if SPFLookups(incs) > SPFMaxLookups {
		return ErrSPFTooMany
	}
	if err := m.Store.SetSiteSPF(siteID, strings.Join(incs, " ")); err != nil {
		return err
	}
	m.syncLocalDNSLogged()
	return nil
}
