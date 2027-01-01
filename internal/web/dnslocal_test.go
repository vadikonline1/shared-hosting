package web

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
)

func TestLocalDNS(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"local.ro"}, "kind": {"php"}, "panel_alias": {"1"}})

	// Without BIND: the tab says so and enabling is refused.
	if _, body := e.get("/sites/1"); !strings.Contains(body, "BIND) nu e instalat") {
		t.Fatal("missing BIND notice")
	}
	if _, body := e.post("/sites/1/dns/local", url.Values{"on": {"1"}}); !strings.Contains(body, "nu e instalat") {
		t.Fatalf("enable without BIND: %s", body)
	}

	d := t.TempDir()
	e.srv.Sites.LocalDNS = &dnszone.Writer{Dir: filepath.Join(d, "zones"), Trigger: filepath.Join(d, "dns-reload")}
	var ports int
	e.srv.Sites.OnDNSPorts = func() { ports++ }
	e.srv.FirewallRules = filepath.Join(d, "rules.json")
	e.get("/settings")
	e.post("/settings", url.Values{"section": {"nameservers"}, "nameservers": {"ns1.local.ro, ns2.host.ro"}})
	if _, body := e.post("/sites/1/dns/local", url.Values{"on": {"1"}}); !strings.Contains(body, "servit acum") {
		t.Fatalf("enable: %s", body)
	}
	zone := func() string {
		b, _ := os.ReadFile(filepath.Join(d, "zones", "local.ro.zone"))
		return string(b)
	}
	z := zone()
	for _, want := range []string{"SOA\tns1.local.ro.", "NS\tns2.host.ro.", "local.ro.\t3600\tIN\tA\t203.0.113.7",
		"www.local.ro.\t3600\tIN\tA", "panel.local.ro.\t3600\tIN\tA", "ns1.local.ro.\t3600\tIN\tA\t203.0.113.7"} {
		if !strings.Contains(z, want) {
			t.Fatalf("zone missing %q:\n%s", want, z)
		}
	}
	if _, err := os.Stat(filepath.Join(d, "dns-reload")); err != nil {
		t.Fatal("root not triggered")
	}

	// A subdomain gets its record; one the user has for that name goes first.
	e.post("/sites/subdomain", url.Values{"name": {"sub"}, "parent": {"local.ro"}})
	if !strings.Contains(zone(), "sub.local.ro.\t3600\tIN\tA\t203.0.113.7") {
		t.Fatalf("no record for the subdomain:\n%s", zone())
	}
	e.post("/sites/1/dns/records", url.Values{"name": {"ext"}, "type": {"CNAME"}, "content": {"x.ro"}})
	if _, body := e.post("/sites/subdomain", url.Values{"name": {"ext"}, "parent": {"local.ro"}}); !strings.Contains(body, "are deja o înregistrare CNAME") {
		t.Fatal("subdomain over a CNAME")
	}
	e.post("/sites/1/dns/records/1/delete", url.Values{})

	// Records: added, conflicting CNAME and injection refused.
	if _, body := e.post("/sites/1/dns/records", url.Values{"name": {"@"}, "type": {"TXT"}, "content": {"google-site-verification=abc"}}); !strings.Contains(body, "adăugată") {
		t.Fatalf("add TXT: %s", body)
	}
	if _, body := e.post("/sites/1/dns/records", url.Values{"name": {"www"}, "type": {"CNAME"}, "content": {"x.ro"}}); !strings.Contains(body, "CNAME nu poate sta") {
		t.Fatalf("CNAME next to A: %s", body)
	}
	if _, body := e.post("/sites/1/dns/records", url.Values{"name": {"x"}, "type": {"A"}, "content": {"1.2.3.4\n@ NS evil."}}); !strings.Contains(body, "invalid") {
		t.Fatalf("injection: %s", body)
	}
	if _, body := e.post("/sites/1/dns/records", url.Values{"name": {"x"}, "type": {"NS"}, "content": {"evil.ro"}}); !strings.Contains(body, "nepermis") {
		t.Fatalf("NS: %s", body)
	}
	serial := zone()[strings.Index(zone(), "( ")+2 : strings.Index(zone(), "( ")+12]
	if !strings.Contains(zone(), `"google-site-verification=abc"`) {
		t.Fatalf("TXT missing:\n%s", zone())
	}

	// Mail adds MX/SPF/DKIM/DMARC and bumps the serial.
	if _, body := e.post("/sites/1/mail/enable", url.Values{}); !strings.Contains(body, "E-mail activat") {
		t.Fatalf("mail: %s", body)
	}
	z = zone()
	for _, want := range []string{"MX\t10 mail.local.ro.", "v=spf1 mx a:mail.local.ro ", "hpanel._domainkey.local.ro.", "_dmarc.local.ro."} {
		if !strings.Contains(z, want) {
			t.Fatalf("zone missing %q:\n%s", want, z)
		}
	}
	if strings.Contains(z, "( "+serial+" ") {
		t.Fatal("serial not bumped")
	}

	// The panel's own records can be changed and given back.
	auto := func(key, name, typ, content, ttl string) string {
		_, body := e.post("/sites/1/dns/auto", url.Values{"key": {key}, "name": {name}, "type": {typ}, "content": {content}, "ttl": {ttl}})
		return body
	}
	auto("auto:addr www.local.ro", "www", "CNAME", "alt.ro", "")
	auto("auto:addr sub.local.ro", "sub", "A", "203.0.113.7", "600")
	if z := zone(); !strings.Contains(z, "www.local.ro.\t3600\tIN\tCNAME\talt.ro.") || strings.Contains(z, "www.local.ro.\t3600\tIN\tA") ||
		!strings.Contains(z, "sub.local.ro.\t600\tIN\tA") || strings.Contains(z, "sub.local.ro.\t3600") {
		t.Fatalf("edited:\n%s", z)
	}
	if body := auto("auto:addr local.ro", "@", "CNAME", "alt.ro", ""); !strings.Contains(body, "CNAME") || !strings.Contains(zone(), "local.ro.\t3600\tIN\tA\t203.0.113.7") {
		t.Fatal("CNAME on the domain itself")
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "A www.local.ro") || !strings.Contains(body, "Restaurează") {
		t.Fatal("no way back")
	}
	for _, k := range []string{"auto:addr www.local.ro", "auto:addr sub.local.ro"} {
		e.post("/sites/1/dns/restore", url.Values{"key": {k}})
	}
	if z := zone(); strings.Contains(z, "CNAME") || !strings.Contains(z, "www.local.ro.\t3600\tIN\tA") || !strings.Contains(z, "sub.local.ro.\t3600") {
		t.Fatalf("restored:\n%s", z)
	}

	// Port 53 is opened while a zone exists.
	if err := e.srv.syncFirewall(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(e.srv.FirewallRules); !strings.Contains(string(b), `"port": 53`) {
		t.Fatalf("firewall: %s", b)
	}
	if ports != 1 {
		t.Fatalf("OnDNSPorts called %d times", ports)
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "ns1.local.ro") || !strings.Contains(body, "google-site-verification") {
		t.Fatal("DNS tab")
	}

	// Delete a record; then turn local DNS off: zone gone, port closed.
	auto("auto:dmarc _dmarc.local.ro", "_dmarc", "TXT", "v=DMARC1; p=none", "")
	recs, _ := e.srv.Store.DNSRecords(1)
	for recs[0].Content != "google-site-verification=abc" {
		recs = recs[1:]
	}
	e.post(fmt.Sprintf("/sites/1/dns/records/%d/delete", recs[0].ID), url.Values{})
	if strings.Contains(zone(), "google-site-verification") {
		t.Fatal("record not deleted")
	}
	e.post("/sites/1/dns/local", url.Values{"on": {"0"}})
	if zone() != "" {
		t.Fatal("zone file kept")
	}
	if rel, _ := e.srv.Store.ReleasedDNS(1); len(rel) != 0 {
		t.Fatalf("starts again without %v", rel)
	}
	e.srv.syncFirewall()
	if b, _ := os.ReadFile(e.srv.FirewallRules); strings.Contains(string(b), `"port": 53`) {
		t.Fatal("port 53 still open")
	}
}
