package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	hostName = "panou.ex.ro"
	hostDKIM = "hpanel._domainkey." + hostName
	hostSPF  = "v=spf1 ip4:203.0.113.7 ~all"
)

func hostMailEnv(t *testing.T) *cfEnv {
	e := newCFEnv(t)
	m := e.srv.Sites
	m.MailHost, m.Mail.Host = hostName, hostName
	if err := m.WriteMail(); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *cfEnv) wantHostMail() {
	e.t.Helper()
	e.want("TXT", hostName, hostSPF)
	if _, c := e.cf.find("TXT", hostDKIM); !strings.HasPrefix(c, "v=DKIM1") {
		e.t.Fatalf("DKIM: %q", c)
	}
}

// The panel's own mail is signed, but its name is no mail domain.
func TestHostMailSigned(t *testing.T) {
	e := hostMailEnv(t)
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(e.mailDir, n)); return string(b) }
	if !strings.Contains(read("dkim_domains"), hostName+": "+hostName+"\n") || strings.Contains(read("domains"), hostName) {
		t.Fatalf("dkim %q domains %q", read("dkim_domains"), read("domains"))
	}
	if _, body := e.get("/settings"); !strings.Contains(body, hostDKIM) || !strings.Contains(body, hostSPF) {
		t.Fatal("records not shown")
	}
}

// Without a site for the domain, a zone the token reaches gets the records;
// what somebody made there stays.
func TestHostMailNoSite(t *testing.T) {
	e := hostMailEnv(t)
	e.srv.Sites.CheckSSL(t.Context())
	e.wantHostMail()
	n := e.cf.calls["POST"] + e.cf.calls["PATCH"]
	e.srv.Sites.CheckSSL(t.Context())
	if e.cf.calls["POST"]+e.cf.calls["PATCH"] != n {
		t.Fatal("written again")
	}

	e = hostMailEnv(t)
	e.cf.put("", "TXT", hostName, "v=spf1 include:alt.ro ~all")
	e.srv.Sites.CheckSSL(t.Context())
	e.want("TXT", hostName, "v=spf1 include:alt.ro ~all")
	if _, c := e.cf.find("TXT", hostDKIM); c == "" {
		t.Fatal("no DKIM next to somebody's SPF")
	}
}

// With a site linked to the zone they are part of the sync, with or without
// mail on the site, and of the local zone.
func TestHostMailSite(t *testing.T) {
	e := hostMailEnv(t)
	e.get("/sites")
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"static"}})
	e.srv.Sites.CheckSSL(t.Context())
	e.wantHostMail() // not linked yet
	e.post("/sites/1/dns", url.Values{"proxied": {"0"}})
	e.sync()
	e.wantHostMail()
	e.settled()
	e.post("/sites/1/dns/local", url.Values{"on": {"1"}})
	if z := e.zone(); !strings.Contains(z, "203.0.113.7 ~all") || !strings.Contains(z, "hpanel._domainkey.panou") {
		t.Fatalf("local zone: %s", z)
	}
	e.post("/sites/1/mail/enable", url.Values{})
	e.sync()
	e.wantHostMail()
	e.post("/sites/1/mail/disable", url.Values{"confirm": {"ex.ro"}})
	e.sync()
	e.wantHostMail()
	e.settled()
}

// A site with the panel's name and mail brings its own records; the key
// stays when its mail goes.
func TestHostMailSameSite(t *testing.T) {
	e := hostMailEnv(t)
	e.get("/sites")
	e.post("/sites", url.Values{"domain": {hostName}, "kind": {"static"}})
	e.post("/sites/1/mail/enable", url.Values{})
	if recs, err := e.srv.Sites.HostMailRecords(); err != nil || len(recs) != 0 {
		t.Fatalf("%v %v", recs, err)
	}
	e.post("/sites/1/mail/disable", url.Values{"confirm": {hostName}})
	if _, err := os.Stat(filepath.Join(e.mailDir, "dkim", hostName+".key")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(e.mailDir, "dkim_domains"))
	if !strings.Contains(string(b), hostName) {
		t.Fatalf("%s", b)
	}
}
