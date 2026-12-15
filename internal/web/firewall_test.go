package web

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/firewall"
)

func TestFirewallRules(t *testing.T) {
	e := newEnv(t)
	d := t.TempDir()
	e.srv.FirewallBase = filepath.Join(d, "firewall.json")
	e.srv.FirewallRules = filepath.Join(d, "rules.json")
	e.srv.FirewallTrigger = filepath.Join(d, "apply")
	os.WriteFile(e.srv.FirewallBase, []byte(`{"backend":"nftables","public_tcp":[80,443],"public_udp":[443],"ssh_port":22,"sftp_port":2222}`), 0o644)
	e.login()
	code, body := e.get("/firewall")
	if code != 200 || !strings.Contains(body, "80, 443") || !strings.Contains(body, "SSH (port 22)") {
		t.Fatalf("firewall page: %d", code)
	}
	add := func(v url.Values) {
		if c, _ := e.post("/firewall", v); c != 200 {
			t.Fatalf("add: %d", c)
		}
	}
	add(url.Values{"service": {"ssh"}, "source": {"203.0.113.7"}, "note": {"birou"}})
	add(url.Values{"service": {"sftp"}, "source": {"2001:db8::/48"}})
	add(url.Values{"service": {"custom"}, "port": {"8080"}, "proto": {"tcp"}, "everyone": {"1"}})
	// Refused: bad IP, empty IP without "everyone", bad port, /0.
	add(url.Values{"service": {"ssh"}, "source": {"1.2.3.4; flush ruleset"}})
	add(url.Values{"service": {"ssh"}, "source": {""}})
	add(url.Values{"service": {"custom"}, "port": {"70000"}, "proto": {"tcp"}, "source": {"1.2.3.4"}})
	add(url.Values{"service": {"ssh"}, "source": {"0.0.0.0/0"}})

	var rules []firewall.Rule
	b, _ := os.ReadFile(e.srv.FirewallRules)
	if err := json.Unmarshal(b, &rules); err != nil || len(rules) != 3 {
		t.Fatalf("rules file: %s", b)
	}
	if _, err := os.Stat(e.srv.FirewallTrigger); err != nil {
		t.Fatal("apply not triggered")
	}
	got, err := firewall.LoadRules(e.srv.FirewallRules)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := firewall.LoadBase(e.srv.FirewallBase)
	out, _ := firewall.Render(base, got)
	for _, want := range []string{"ip saddr 203.0.113.7/32 tcp dport 22 ", "ip6 saddr 2001:db8::/48 tcp dport 2222 ", "    tcp dport 8080 "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	_, body = e.get("/firewall")
	if !strings.Contains(body, "203.0.113.7/32") || !strings.Contains(body, "birou") {
		t.Fatal("rule not listed")
	}
	rs, _ := e.srv.Store.FirewallRules()
	if c, _ := e.post("/firewall/"+itoa(rs[0].ID)+"/delete", url.Values{}); c != 200 {
		t.Fatal("delete")
	}
	b, _ = os.ReadFile(e.srv.FirewallRules)
	json.Unmarshal(b, &rules)
	if len(rules) != 2 {
		t.Fatalf("after delete: %s", b)
	}
}
func itoa(n int64) string { return strconv.FormatInt(n, 10) }
