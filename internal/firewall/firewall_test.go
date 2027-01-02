package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeSource(t *testing.T) {
	ok := map[string]string{
		"1.2.3.4": "1.2.3.4/32", " 10.0.0.9/8 ": "10.0.0.0/8", "2001:db8::1": "2001:db8::1/128",
		"2001:db8::5/48": "2001:db8::/48", "::ffff:1.2.3.4": "1.2.3.4/32", "": "",
	}
	for in, want := range ok {
		if got, err := NormalizeSource(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "1.2.3.4; flush ruleset", "fe80::1%eth0", "host.ro", "1.2.3.4/33", "{1.2.3.4}"} {
		if _, err := NormalizeSource(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRenderAndLoad(t *testing.T) {
	d := t.TempDir()
	rules := `[{"port":22,"proto":"tcp","source":"203.0.113.7","note":"x\" accept; flush"},
	{"port":2222,"proto":"tcp","source":"2001:db8::/48"},{"port":22,"proto":"tcp","source":"203.0.113.7/32"},
	{"port":8080,"proto":"tcp","source":""},{"port":51820,"proto":"udp","source":"198.51.100.0/24"}]`
	p := filepath.Join(d, "rules.json")
	os.WriteFile(p, []byte(rules), 0o600)
	rs, err := LoadRules(p)
	if err != nil {
		t.Fatal(err)
	}
	b := Base{Backend: BackendNftables, PublicTCP: []int{443, 80, 443}, PublicUDP: []int{443}, SSHPort: 22, SFTPPort: 2222}
	out, err := Render(b, rs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"policy drop;",
		`oif != "lo" tcp dport 25 meta skuid != { 0`,
		`tcp dport { 80, 443 } ct state new accept comment "public"`,
		`udp dport { 443 } accept comment "public"`,
		"ip saddr 203.0.113.7/32 tcp dport 22 ct state new accept",
		"ip6 saddr 2001:db8::/48 tcp dport 2222 ct state new accept",
		"    tcp dport 8080 ct state new accept",
		"ip saddr 198.51.100.0/24 udp dport 51820 accept",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Count(out, "dport 22 ") != 1 || strings.Contains(out, "flush") {
		t.Errorf("duplicate or note leaked:\n%s", out)
	}
	if strings.Contains(out, "dport 22 ct state new accept\n") && !strings.Contains(out, "saddr 203.0.113.7/32 tcp dport 22") {
		t.Error("ssh open to everyone")
	}
	tcp, udp := Ports(b, rs)
	if len(tcp) != 5 || len(udp) != 2 {
		t.Errorf("ports %v %v", tcp, udp)
	}

	// Bad content, symlinks and missing files.
	for _, bad := range []string{`[{"port":0,"proto":"tcp"}]`, `[{"port":22,"proto":"icmp"}]`, `[{"port":22,"proto":"tcp","source":"1.2.3.4 } accept"}]`, `{`} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := LoadRules(p); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	secret := filepath.Join(d, "secret")
	os.WriteFile(secret, []byte(`[]`), 0o600)
	link := filepath.Join(d, "link.json")
	os.Symlink(secret, link)
	if _, err := LoadRules(link); err == nil {
		t.Error("symlink followed")
	}
	if rs, err := LoadRules(filepath.Join(d, "none.json")); err != nil || rs != nil {
		t.Error("missing file should mean no rules")
	}
}

func TestWriteStatusNoSymlink(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "victim")
	os.WriteFile(target, []byte("keep"), 0o600)
	st := filepath.Join(d, "status")
	os.Symlink(target, st+".tmp")
	if err := WriteStatus(st, -1, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("followed symlink")
	}
	if b, _ := os.ReadFile(st); !strings.Contains(string(b), "result=ok") {
		t.Fatal(string(b))
	}
}

func TestRenderDrop(t *testing.T) {
	rules := []Rule{{Source: "203.0.113.5", Drop: true, Port: 22, Proto: "tcp"}, {Source: "2001:db8::1", Drop: true}, {Port: 22, Proto: "tcp", Source: "198.51.100.1"}}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			t.Fatal(err)
		}
	}
	if (&Rule{Drop: true}).Validate() == nil {
		t.Fatal("drop without a source accepted")
	}
	out, err := Render(Base{PublicTCP: []int{443}}, rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`ip saddr 203.0.113.5/32 drop`, `ip6 saddr 2001:db8::1/128 drop`, `ip saddr 198.51.100.1/32 tcp dport 22`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Index(out, "drop comment") > strings.Index(out, `comment "public"`) {
		t.Error("drops must come before the public ports")
	}
	tcp, _ := Ports(Base{}, rules)
	if len(tcp) != 1 || tcp[0] != 22 {
		t.Errorf("ports: %v", tcp)
	}
}
