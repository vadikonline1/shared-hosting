// Package dnszone builds BIND zone files for the sites whose DNS is served
// by this server (when Cloudflare is not used), and applies them as root.
//
// The panel (user hpanel) writes the zone files and a manifest into its own
// directory and touches a trigger file. Root (hpanel-dns-apply.service)
// copies each zone into BIND's directory only after named-checkzone accepts
// it, writes the zones.conf that named.conf includes, checks the whole
// configuration and reloads named. Every name and value is validated on
// both sides, so the panel cannot inject BIND configuration.
package dnszone

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Types users can add. SOA and NS come from the panel.
var Types = []string{"A", "AAAA", "CNAME", "MX", "TXT", "CAA", "SRV"}

// Record is one resource record. Name is a fully qualified name without
// the trailing dot.
type Record struct {
	Name     string
	Type     string
	Content  string
	TTL      int
	Priority int // MX, SRV
	// Proxied: through Cloudflare's proxy (A, AAAA, CNAME). Zone files
	// don't have it.
	Proxied bool
}

// Proxiable reports whether Cloudflare can proxy records of a type.
func Proxiable(typ string) bool { return typ == "A" || typ == "AAAA" || typ == "CNAME" }

// Zone is one zone file.
type Zone struct {
	Origin  string
	Serial  uint32
	NS      []string // nameserver host names
	Records []Record
}

var (
	labelRe  = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	caaRe    = regexp.MustCompile(`^(0|128) (issue|issuewild|iodef) "[\x21\x23-\x5b\x5d-\x7e]*"$`)
	srvRe    = regexp.MustCompile(`^([0-9]{1,5}) ([0-9]{1,5}) (\S+)$`)
	DefaultT = 3600
)

// AutoTTL is Cloudflare's "automatic" TTL; zone files get autoSeconds.
const (
	AutoTTL     = 1
	autoSeconds = 300
)

// ValidName reports whether s is a host name (labels of letters, digits,
// "-" and "_"; "*" allowed only as the whole first label when wild).
func ValidName(s string, wild bool) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for i, l := range labels {
		if l == "*" && i == 0 && wild && len(labels) > 1 {
			continue
		}
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// ValidOrigin reports whether s can be a zone origin: at least two labels,
// no wildcard, no underscore.
func ValidOrigin(s string) bool {
	return strings.Contains(s, ".") && !strings.Contains(s, "_") && ValidName(s, false)
}

// FQDN turns a name relative to origin ("@", "www", "a.b") into a full
// name. A name that already ends with the origin is kept.
func FQDN(name, origin string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	switch {
	case name == "" || name == "@":
		return origin
	case name == origin || strings.HasSuffix(name, "."+origin):
		return name
	}
	return name + "." + origin
}

// Check validates a record that belongs to origin and normalizes it.
func (r *Record) Check(origin string) error { return r.check(origin, false) }

// CheckFlat is Check for a zone in Cloudflare, where the domain itself can
// be a CNAME.
func (r *Record) CheckFlat(origin string) error { return r.check(origin, true) }

func (r *Record) check(origin string, flat bool) error {
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	r.Name = FQDN(r.Name, origin)
	r.Content = strings.TrimSpace(r.Content)
	if !ValidName(r.Name, true) || (r.Name != origin && !strings.HasSuffix(r.Name, "."+origin)) {
		return fmt.Errorf("nume invalid: %q", r.Name)
	}
	if r.TTL == 0 {
		r.TTL = DefaultT
	}
	if !Proxiable(r.Type) {
		r.Proxied = false
	}
	if r.Proxied {
		r.TTL = AutoTTL
	}
	if r.Type != "MX" && r.Type != "SRV" {
		r.Priority = 0
	}
	if r.TTL != AutoTTL && r.TTL < 60 || r.TTL > 86400 {
		return errors.New("TTL între 60 și 86400 de secunde")
	}
	if r.Priority < 0 || r.Priority > 65535 {
		return errors.New("prioritate între 0 și 65535")
	}
	switch r.Type {
	case "A", "AAAA":
		a, err := netip.ParseAddr(r.Content)
		if err != nil || a.Zone() != "" || (r.Type == "A") != a.Is4() {
			return fmt.Errorf("adresă %s invalidă: %q", r.Type, r.Content)
		}
		r.Content = a.String()
	case "CNAME", "MX":
		h := strings.TrimSuffix(strings.ToLower(r.Content), ".")
		if !ValidName(h, false) {
			return fmt.Errorf("nume de host invalid: %q", r.Content)
		}
		r.Content = h
		if r.Type == "CNAME" && r.Name == origin && !flat {
			return errors.New("CNAME nu poate fi pus pe domeniul principal (@)")
		}
	case "TXT":
		if r.Content == "" || len(r.Content) > 2048 {
			return errors.New("textul TXT trebuie să aibă între 1 și 2048 de caractere")
		}
		for _, c := range r.Content {
			if c < 0x20 || c > 0x7e {
				return errors.New("TXT acceptă doar caractere ASCII afișabile")
			}
		}
	case "CAA":
		if !caaRe.MatchString(r.Content) {
			return errors.New(`CAA: format „0 issue "letsencrypt.org"”`)
		}
	case "SRV":
		m := srvRe.FindStringSubmatch(r.Content)
		if m == nil {
			return errors.New("SRV: format „greutate port țintă”, ex. „5 5060 sip.exemplu.ro”")
		}
		w, _ := strconv.Atoi(m[1])
		p, _ := strconv.Atoi(m[2])
		t := strings.TrimSuffix(strings.ToLower(m[3]), ".")
		if w > 65535 || p > 65535 || !ValidName(t, false) {
			return errors.New("SRV: greutate sau port invalid, ori țintă invalidă")
		}
		r.Content = fmt.Sprintf("%d %d %s", w, p, t)
	default:
		return fmt.Errorf("tip de înregistrare nepermis: %q", r.Type)
	}
	return nil
}

// Conflicts reports why r cannot sit next to the existing records: a
// CNAME must be the only record at its name.
func Conflicts(r Record, existing []Record) error {
	for _, e := range existing {
		if e.Name != r.Name {
			continue
		}
		if r.Type == "CNAME" || e.Type == "CNAME" {
			return fmt.Errorf("%s are deja o înregistrare %s: CNAME nu poate sta lângă alte înregistrări", e.Name, e.Type)
		}
		if e.Type == r.Type && e.Content == r.Content && e.Priority == r.Priority {
			return errors.New("înregistrarea există deja")
		}
	}
	return nil
}

// QuoteTXT writes a text as quoted strings of at most 255 characters.
func QuoteTXT(s string) string {
	var parts []string
	for len(s) > 0 {
		n := min(len(s), 255)
		chunk := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s[:n])
		parts = append(parts, `"`+chunk+`"`)
		s = s[n:]
	}
	return strings.Join(parts, " ")
}

func (r Record) rdata() string {
	switch r.Type {
	case "CNAME":
		return r.Content + "."
	case "MX":
		return fmt.Sprintf("%d %s.", r.Priority, r.Content)
	case "SRV":
		return fmt.Sprintf("%d %s.", r.Priority, r.Content)
	case "TXT":
		return QuoteTXT(r.Content)
	}
	return r.Content
}

// Render writes the zone file. Records must already be checked.
func Render(z Zone) []byte {
	var b strings.Builder
	ns := z.NS
	if len(ns) == 0 {
		ns = []string{"ns1." + z.Origin}
	}
	fmt.Fprintf(&b, "; Generat de hpanel. Modificările manuale se pierd.\n$ORIGIN %s.\n$TTL %d\n", z.Origin, DefaultT)
	fmt.Fprintf(&b, "@\tIN\tSOA\t%s. hostmaster.%s. ( %d 3600 900 1209600 300 )\n", ns[0], z.Origin, z.Serial)
	for _, n := range ns {
		fmt.Fprintf(&b, "@\t%d\tIN\tNS\t%s.\n", DefaultT, n)
	}
	for _, r := range z.Records {
		ttl := r.TTL
		if ttl == AutoTTL {
			ttl = autoSeconds
		}
		fmt.Fprintf(&b, "%s.\t%d\tIN\t%s\t%s\n", r.Name, ttl, r.Type, r.rdata())
	}
	return []byte(b.String())
}

// Hash identifies a zone's content regardless of its serial.
func Hash(z Zone) string {
	z.Serial = 0
	h := sha256.Sum256(Render(z))
	return hex.EncodeToString(h[:])
}

// NextSerial is the date-based serial after prev (YYYYMMDDnn).
func NextSerial(prev uint32, now time.Time) uint32 {
	y, m, d := now.UTC().Date()
	base := uint32(y*1000000 + int(m)*10000 + d*100)
	if prev >= base {
		return prev + 1
	}
	return base
}

// UnquoteTXT is the text of a TXT record written with or without quotes
// (several quoted strings are joined). Anything else is returned as it is.
func UnquoteTXT(s string) string {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, `"`) {
		return s
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(t); i++ {
		switch c := t[i]; {
		case c == '"':
			in = !in
		case !in && (c == ' ' || c == '\t'):
		case !in:
			return s
		case c == '\\' && i+1 < len(t):
			i++
			b.WriteByte(t[i])
		default:
			b.WriteByte(c)
		}
	}
	if in {
		return s
	}
	return b.String()
}
