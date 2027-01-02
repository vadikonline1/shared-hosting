// Package firewall renders and applies hpanel's nftables table.
//
// Everything is closed by default. The installer writes the base
// (/etc/hpanel/firewall.json, root-owned): the backend and the ports that are
// open to everyone (web, and mail when installed). Every other port, SSH and
// SFTP included, is open only to the addresses the administrator allows in
// the panel. The panel (unprivileged) writes those rules to a file; root
// applies them through a fixed systemd unit running "hpanel firewall-apply",
// which validates every field again before building the ruleset.
package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/template"
	"time"
)

const (
	BackendNftables  = "nftables"
	BackendFirewalld = "firewalld"
	BackendNone      = "none"

	MaxRules = 1000
	maxFile  = 1 << 20
)

// Base is the root-owned part: which ports are public and named services.
type Base struct {
	Backend   string `json:"backend"`
	PublicTCP []int  `json:"public_tcp"`
	PublicUDP []int  `json:"public_udp"`
	SSHPort   int    `json:"ssh_port"`
	SFTPPort  int    `json:"sftp_port"`
}

// Rule opens one port to one source (an address or a CIDR; "" = everyone).
type Rule struct {
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Source string `json:"source"`
	Note   string `json:"note,omitempty"`
	// Drop blocks every packet from Source (a banned address); Port and
	// Proto are not used.
	Drop bool `json:"drop,omitempty"`
}

// NormalizeSource returns the canonical prefix for an address or CIDR. ""
// means everyone; /0 prefixes are refused so that is always explicit.
func NormalizeSource(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", fmt.Errorf("adresă IP invalidă")
		}
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return "", fmt.Errorf("adresă IP sau CIDR invalid: folosește 1.2.3.4, 1.2.3.0/24 sau 2001:db8::/48")
	}
	p = p.Masked()
	if p.Bits() == 0 {
		return "", fmt.Errorf("pentru acces de oriunde lasă câmpul gol")
	}
	return p.String(), nil
}

// Validate checks and normalizes one rule.
func (r *Rule) Validate() error {
	if r.Drop {
		src, err := NormalizeSource(r.Source)
		if err != nil {
			return err
		}
		if src == "" {
			return fmt.Errorf("blocarea cere o adresă")
		}
		*r = Rule{Source: src, Drop: true}
		return nil
	}
	if r.Port < 1 || r.Port > 65535 {
		return fmt.Errorf("port invalid")
	}
	if r.Proto != "tcp" && r.Proto != "udp" {
		return fmt.Errorf("protocol invalid")
	}
	src, err := NormalizeSource(r.Source)
	if err != nil {
		return err
	}
	r.Source = src
	// The note is only shown in the panel; it never reaches nft.
	r.Note = ""
	return nil
}

func (b *Base) Validate() error {
	switch b.Backend {
	case BackendNftables, BackendFirewalld, BackendNone:
	default:
		return fmt.Errorf("backend necunoscut")
	}
	for _, p := range append(slices.Clone(b.PublicTCP), b.PublicUDP...) {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port public invalid")
		}
	}
	for _, p := range []int{b.SSHPort, b.SFTPPort} {
		if p < 0 || p > 65535 {
			return fmt.Errorf("port invalid")
		}
	}
	return nil
}

// readSafe reads a regular file without following a symlink (the rules file
// lives in a directory the panel user owns).
func readSafe(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("nu e un fișier obișnuit")
	}
	return io.ReadAll(io.LimitReader(f, maxFile+1))
}

func LoadBase(path string) (Base, error) {
	var b Base
	data, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(data, &b); err != nil {
		return b, fmt.Errorf("%s: JSON invalid", path)
	}
	return b, b.Validate()
}

// LoadRules reads the panel's rules file. A missing file means no rules.
// Errors never quote the file's content.
func LoadRules(path string) ([]Rule, error) {
	data, err := readSafe(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("fișierul de reguli nu poate fi citit")
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("fișierul de reguli e prea mare")
	}
	var rules []Rule
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, fmt.Errorf("fișierul de reguli nu e JSON valid")
	}
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("prea multe reguli (maxim %d)", MaxRules)
	}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return nil, fmt.Errorf("regula %d: %v", i+1, err)
		}
	}
	return rules, nil
}

type nftRule struct {
	Family, Source, Proto string
	Port                  int
}

var nftTpl = template.Must(template.New("nft").Parse(`#!/usr/sbin/nft -f
# Generated by "hpanel firewall-apply". Do not edit: rules are managed in the
# panel (Firewall), public ports in /etc/hpanel/firewall.json.
table inet hpanel
delete table inet hpanel

table inet hpanel {
  chain input {
    type filter hook input priority filter; policy drop;

    ct state established,related accept
    ct state invalid drop
    iif "lo" accept
{{- range .Drops}}
    {{.Family}} saddr {{.Source}} drop comment "banned"
{{- end}}

    meta l4proto icmp accept
    meta l4proto ipv6-icmp accept
{{- if .TCP}}

    tcp dport { {{.TCP}} } ct state new accept comment "public"
{{- end}}
{{- if .UDP}}
    udp dport { {{.UDP}} } accept comment "public"
{{- end}}
{{- range .Rules}}
    {{if .Family}}{{.Family}} saddr {{.Source}} {{end}}{{.Proto}} dport {{.Port}} {{if eq .Proto "tcp"}}ct state new {{end}}accept
{{- end}}
  }

  # Only the mail server talks to other mail servers: a script on a site can't
  # go around its limits and logins. Sending with a login uses 465 or 587.
  chain output {
    type filter hook output priority filter; policy accept;
    oif != "lo" tcp dport 25 meta skuid != { {{.Mailers}} } reject with tcp reset
  }
}
`))

// mailers are the Linux users that may connect to port 25 of other servers:
// root and Exim's.
var mailers = func() []int {
	out := []int{0}
	for _, n := range []string{"exim", "Debian-exim"} {
		if u, err := user.Lookup(n); err == nil {
			if id, err := strconv.Atoi(u.Uid); err == nil {
				out = append(out, id)
			}
		}
	}
	return out
}

func joinPorts(p []int) string {
	p = slices.Clone(p)
	slices.Sort(p)
	p = slices.Compact(p)
	s := make([]string, len(p))
	for i, v := range p {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ", ")
}

// Render builds the nftables ruleset. Rules must be validated.
func Render(b Base, rules []Rule) (string, error) {
	var rs, drops []nftRule
	seen := map[nftRule]bool{}
	for _, r := range rules {
		if r.Drop {
			p, err := netip.ParsePrefix(r.Source)
			if err != nil {
				return "", fmt.Errorf("sursă invalidă")
			}
			n := nftRule{Source: p.String(), Family: "ip", Proto: "drop"}
			if p.Addr().Is6() {
				n.Family = "ip6"
			}
			if !seen[n] {
				seen[n] = true
				drops = append(drops, n)
			}
			continue
		}
		n := nftRule{Proto: r.Proto, Port: r.Port}
		if r.Source != "" {
			p, err := netip.ParsePrefix(r.Source)
			if err != nil {
				return "", fmt.Errorf("sursă invalidă")
			}
			n.Source = p.String()
			n.Family = "ip"
			if p.Addr().Is6() {
				n.Family = "ip6"
			}
		}
		if !seen[n] {
			seen[n] = true
			rs = append(rs, n)
		}
	}
	var buf bytes.Buffer
	err := nftTpl.Execute(&buf, map[string]any{"TCP": joinPorts(b.PublicTCP), "UDP": joinPorts(b.PublicUDP), "Rules": rs, "Drops": drops, "Mailers": joinPorts(mailers())})
	return buf.String(), err
}

// Ports lists every port the ruleset may accept (for firewalld, which must
// also let them through: packets pass both firewalld's table and ours).
func Ports(b Base, rules []Rule) (tcp, udp []int) {
	tcp, udp = slices.Clone(b.PublicTCP), slices.Clone(b.PublicUDP)
	for _, r := range rules {
		if r.Drop {
			continue
		}
		if r.Proto == "tcp" {
			tcp = append(tcp, r.Port)
		} else {
			udp = append(udp, r.Port)
		}
	}
	slices.Sort(tcp)
	slices.Sort(udp)
	return slices.Compact(tcp), slices.Compact(udp)
}

// Apply validates, writes nftPath and loads it (nft -f is atomic: on error the
// old ruleset stays). Run as root.
func Apply(b Base, rules []Rule, nftPath string) error {
	if b.Backend == BackendNone {
		return nil
	}
	text, err := Render(b, rules)
	if err != nil {
		return err
	}
	tmp := nftPath + ".new"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("nft", "-c", "-f", tmp).CombinedOutput(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("nft -c: %v: %s", err, bytes.TrimSpace(out))
	}
	if err := os.Rename(tmp, nftPath); err != nil {
		return err
	}
	// firewalld must also let the ports through. At boot it may not run yet;
	// the ports added on earlier runs are permanent, so skip it then.
	if b.Backend == BackendFirewalld && exec.Command("firewall-cmd", "--state").Run() == nil {
		tcp, udp := Ports(b, rules)
		changed := false
		for _, l := range []struct {
			proto string
			ports []int
		}{{"tcp", tcp}, {"udp", udp}} {
			for _, p := range l.ports {
				spec := fmt.Sprintf("%d/%s", p, l.proto)
				if exec.Command("firewall-cmd", "--permanent", "--query-port="+spec).Run() != nil {
					if out, err := exec.Command("firewall-cmd", "--permanent", "--add-port="+spec).CombinedOutput(); err != nil {
						return fmt.Errorf("firewall-cmd: %v: %s", err, bytes.TrimSpace(out))
					}
					changed = true
				}
			}
		}
		if changed {
			if out, err := exec.Command("firewall-cmd", "--reload").CombinedOutput(); err != nil {
				return fmt.Errorf("firewall-cmd --reload: %v: %s", err, bytes.TrimSpace(out))
			}
		}
	}
	if out, err := exec.Command("nft", "-f", nftPath).CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// WriteStatus records the result for the panel in a root-owned directory
// (never in one the panel user can write: no symlink tricks on root).
func WriteStatus(path string, gid int, applyErr error) error {
	msg := "ok"
	if applyErr != nil {
		msg = strings.ReplaceAll(applyErr.Error(), "\n", " ")
	}
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return err
	}
	fmt.Fprintf(f, "result=%s\nchecked=%s\n", map[bool]string{true: "ok", false: "failed"}[applyErr == nil], time.Now().Format(time.RFC3339))
	fmt.Fprintf(f, "message=%s\n", msg)
	f.Close()
	if gid >= 0 {
		os.Chown(tmp, 0, gid)
	}
	return os.Rename(tmp, path)
}

// WriteRules saves the rules for root to apply (atomic rename).
func WriteRules(path string, rules []Rule) error {
	if rules == nil {
		rules = []Rule{}
	}
	data, err := json.MarshalIndent(rules, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepathDir(path), ".fw-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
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

func filepathDir(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}

// ReadStatus parses a key=value status file (missing: empty map).
func ReadStatus(path string) map[string]string {
	out := map[string]string{}
	if path == "" {
		return out
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[k] = v
		}
	}
	return out
}
