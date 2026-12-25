package shield

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Paths are the files the two halves share.
type Paths struct {
	// Desired and ListsFile are written by the panel, read by root.
	Desired, ListsFile string
	// State is written by root, read by the panel.
	State string
	// ListsDir holds the downloaded lists (panel only).
	ListsDir string
}

// NewPaths returns the standard places under the panel's data directory
// and root's state directory.
func NewPaths(dataDir, stateDir string) Paths {
	return Paths{
		Desired:   filepath.Join(dataDir, "run", "shield.json"),
		ListsFile: filepath.Join(dataDir, "run", "shield-lists.txt"),
		State:     filepath.Join(stateDir, "shield.json"),
		ListsDir:  filepath.Join(dataDir, "shield"),
	}
}

// Desired is what the panel wants the kernel to do.
type Desired struct {
	Enabled bool `json:"enabled"`
	// Monitor: scans and floods are only reported, not dropped.
	Monitor bool     `json:"monitor"`
	Allow   []string `json:"allow"`
	Bans    []KBan   `json:"bans"`
	Nets    []string `json:"nets"`
	// Lists is the hash of the lists file ("" = no lists).
	Lists string `json:"lists"`
	// Flood: new web connections per second; Scan: closed ports tried per
	// minute. 0 = off.
	Flood int `json:"flood"`
	Scan  int `json:"scan"`
}

// KBan is one blocked address (IPv6: the /64 it belongs to).
type KBan struct {
	IP    string `json:"ip"`
	Until int64  `json:"until"` // unix, 0 = permanent
}

// Key is how an attacker is counted and blocked: the address, or the whole
// /64 for IPv6, which one machine can use freely.
func Key(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

// keyString is the form stored in the database: "1.2.3.4", "2001:db8::/64".
func keyString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// effectiveAllow is everything that must never be blocked: this server,
// the allow list, the addresses with access in the firewall, Cloudflare.
func effectiveAllow(st *store.Store, ls *listStore, now time.Time) ([]netip.Prefix, error) {
	out := mustPrefixes("127.0.0.0/8", "::1/128")
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					ip = ip.Unmap().WithZone("")
					out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
				}
			}
		}
	}
	list, err := st.Allows(now)
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		if p, err := ParsePrefix(a.CIDR); err == nil {
			out = append(out, p)
		}
	}
	rules, err := st.FirewallRules()
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		// Temporary rules (access given to others) are no exemption.
		if r.Source == "" || !r.Expires.IsZero() {
			continue
		}
		if p, err := ParsePrefix(r.Source); err == nil {
			out = append(out, p)
		}
	}
	return Merge(append(out, ls.cloudflare()...)), nil
}

// Sync writes the desired state from the database. It is also used by the
// command line, outside the running panel.
func Sync(st *store.Store, p Paths) error {
	if p.Desired == "" {
		return nil
	}
	now := time.Now()
	ls := &listStore{Dir: p.ListsDir}
	s := LoadSettings(st)
	d := Desired{Enabled: s.Mode != ModeOff, Monitor: s.Mode == ModeMonitor}
	allow, err := effectiveAllow(st, ls, now)
	if err != nil {
		return err
	}
	for _, a := range allow {
		d.Allow = append(d.Allow, a.String())
	}
	if r := s.Rules["conn_flood"]; r.On {
		d.Flood = r.Max
	}
	if r := s.Rules["port_scan"]; r.On {
		d.Scan = r.Max
	}
	if s.Mode == ModeBlock {
		bans, err := st.IPBans(now)
		if err != nil {
			return err
		}
		until := map[netip.Prefix]int64{}
		var nets []netip.Prefix
		for _, b := range bans {
			if !b.Firewall {
				continue
			}
			p, err := ParsePrefix(b.IP)
			if err != nil {
				continue
			}
			if p.IsSingleIP() {
				p = Key(p.Addr())
			}
			if !p.IsSingleIP() && !(p.Addr().Is6() && p.Bits() == 64) {
				nets = append(nets, p)
				continue
			}
			u := int64(0)
			if !b.Until.IsZero() {
				u = b.Until.Unix()
			}
			if old, ok := until[p]; ok && (old == 0 || u != 0 && old > u) {
				continue
			}
			until[p] = u
		}
		for p, u := range until {
			d.Bans = append(d.Bans, KBan{IP: p.Addr().String(), Until: u})
		}
		sort.Slice(d.Bans, func(i, j int) bool { return d.Bans[i].IP < d.Bans[j].IP })
		for _, n := range Merge(nets) {
			d.Nets = append(d.Nets, n.String())
		}
		var buf bytes.Buffer
		for _, p := range ls.combined(s) {
			fmt.Fprintln(&buf, p)
		}
		if buf.Len() > 0 {
			h := sha256.Sum256(buf.Bytes())
			d.Lists = hex.EncodeToString(h[:])
			if err := writeChanged(p.ListsFile, buf.Bytes()); err != nil {
				return err
			}
		}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return writeChanged(p.Desired, b)
}

func writeChanged(path string, b []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return nil
	}
	return writeAtomic(path, b)
}

// maxDeny bounds the addresses OpenLiteSpeed refuses itself.
const maxDeny = 500

// WebRules is what OpenLiteSpeed needs from the shield.
type WebRules struct {
	// Trusted proxies (Cloudflare): their header names the real visitor.
	Trusted []string
	// Deny: blocked visitors who come through those proxies.
	Deny []string
	// HideFiles refuses .env, .git, database dumps and the like.
	HideFiles bool
}

// Web returns the current rules for OpenLiteSpeed.
func Web(st *store.Store, p Paths) WebRules {
	s := LoadSettings(st)
	w := WebRules{HideFiles: s.HideFiles}
	for _, c := range (&listStore{Dir: p.ListsDir}).cloudflare() {
		w.Trusted = append(w.Trusted, c.String())
	}
	if s.Mode != ModeBlock {
		return w
	}
	bans, err := st.IPBans(time.Now())
	if err != nil {
		return w
	}
	for _, b := range bans {
		if b.Firewall && b.Proxied && len(w.Deny) < maxDeny {
			if q, err := ParsePrefix(b.IP); err == nil {
				w.Deny = append(w.Deny, keyString(q))
			}
		}
	}
	sort.Strings(w.Deny)
	return w
}

// State is what root reports back.
type State struct {
	At    time.Time `json:"at"`
	Error string    `json:"error,omitempty"`
	On    bool      `json:"on"`
	// Dropped packets since the daemon started (Since), by cause.
	Since   time.Time        `json:"since"`
	Dropped map[string]int64 `json:"dropped"`
	// Caught by the kernel in the last minutes.
	Caught []Caught `json:"caught"`
	// Hits: packets dropped per blocked address during its current ban.
	Hits  map[string]int64 `json:"hits"`
	Lists int              `json:"lists"` // networks loaded from lists
}

// Caught is an address the kernel saw scanning or flooding.
type Caught struct {
	IP   string `json:"ip"`
	Rule string `json:"rule"` // port_scan, conn_flood
	At   int64  `json:"at"`
}

// ReadState reads root's report (zero when there is none).
func ReadState(path string) State {
	var s State
	b, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}
