package web

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWildcard(t *testing.T) {
	e := newEnv(t)
	e.login()
	// Without Cloudflare: refused.
	e.post("/sites", url.Values{"domain": {"plain.ro"}, "kind": {"static"}})
	if _, body := e.post("/sites/1/wildcard", url.Values{"on": {"1"}}); !strings.Contains(body, "Cloudflare") {
		t.Fatal("wildcard without Cloudflare accepted")
	}

	e.get("/settings")
	e.post("/settings", url.Values{"section": {"cloudflare"}, "cf_token": {"tok-1234567890"}})
	e.post("/sites", url.Values{"domain": {"multi.ro"}, "kind": {"php"}, "panel_alias": {"1"}, "cloudflare": {"1"}})
	e.post("/sites/2/ssl", url.Values{})
	if _, body := e.post("/sites/2/wildcard", url.Values{"on": {"1"}}); !strings.Contains(body, "*.multi.ro") {
		t.Fatalf("wildcard on: %s", body)
	}
	if e.dns.records["*.multi.ro"] != "203.0.113.7" {
		t.Fatalf("wildcard DNS record: %v", e.dns.records)
	}
	if !slices.Equal(e.ssl.domains, []string{"multi.ro", "*.multi.ro"}) || e.ssl.opt.CloudflareToken == "" {
		t.Fatalf("certificate: %v %+v", e.ssl.domains, e.ssl.opt)
	}
	main, _ := os.ReadFile(filepath.Join(e.conf, "main.conf"))
	if !strings.Contains(string(main), "site_multi_ro multi.ro, www.multi.ro, *.multi.ro") ||
		!strings.Contains(string(main), "panel_multi_ro panel.multi.ro, admin.multi.ro") {
		t.Fatalf("main.conf:\n%s", main)
	}

	// Off: the record goes, the map loses *.
	e.post("/sites/2/wildcard", url.Values{"on": {"0"}})
	if _, ok := e.dns.records["*.multi.ro"]; ok {
		t.Fatal("wildcard record left")
	}
	main, _ = os.ReadFile(filepath.Join(e.conf, "main.conf"))
	if strings.Contains(string(main), "*.multi.ro") {
		t.Fatal("wildcard still mapped")
	}
}
