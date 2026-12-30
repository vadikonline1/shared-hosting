package web

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/certscan"
	"github.com/vadikonline1/shared-hosting/internal/health"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

const testDay = 24 * time.Hour

func TestCertWatch(t *testing.T) {
	e := sslEnv(t)
	m := e.srv.Sites
	dir := t.TempDir()
	m.CertReport, m.CertRequest = filepath.Join(dir, "certs.json"), filepath.Join(dir, "request")
	now := time.Now().Truncate(time.Second)
	file := func(name, path string, left, life time.Duration) certscan.Cert {
		return certscan.Cert{Paths: []string{path}, Name: name, Hosts: []string{name}, Issuer: "Some CA", NotBefore: now.Add(left - life), NotAfter: now.Add(left)}
	}
	report := func(l ...certscan.Cert) {
		t.Helper()
		if err := (certscan.Report{At: now, Certs: l}).Write(m.CertReport); err != nil {
			t.Fatal(err)
		}
	}
	var notes []string
	m.Notify = func(s, b string) { notes = append(notes, s+"\n"+b) }
	// check returns what is sent after d days.
	check := func(d float64) string {
		t.Helper()
		notes = nil
		if err := m.CheckCertDates(now.Add(time.Duration(d * float64(testDay)))); err != nil {
			t.Fatal(err)
		}
		if len(notes) > 1 {
			t.Fatalf("more than one message: %q", notes)
		}
		return strings.Join(notes, "")
	}

	year := 365 * testDay
	report(file("mail.ro", "/etc/ssl/mail.crt", 40*testDay, year),
		file("old.ro", "/etc/ssl/old.crt", -5*testDay, year))
	if s := check(0); s != "" {
		t.Fatalf("too early, or a left-over announced: %s", s)
	}
	for _, c := range []struct {
		at   float64
		want string
	}{
		{9.9, ""}, {10, "expiră în 30 de zile"}, {11, ""}, {25, "expiră în 15 zile"}, {36, ""}, {37, "expiră în 3 zile"},
		{38, "expiră în 2 zile"}, {38.5, ""}, {39, "expiră în cel mult o zi"}, {40, "a expirat"}, {41, ""},
	} {
		s := check(c.at)
		if (s == "") != (c.want == "") || !strings.Contains(s, c.want) || s != "" && !strings.Contains(s, "/etc/ssl/mail.crt") {
			t.Fatalf("after %v days: %q", c.at, s)
		}
	}
	// Gone from one report and back: not told again. Renewed: starts over.
	report()
	check(41)
	report(file("mail.ro", "/etc/ssl/mail.crt", 40*testDay, year))
	if s := check(41); s != "" {
		t.Fatal(s)
	}
	report(file("mail.ro", "/etc/ssl/mail.crt", 400*testDay, year))
	if s := check(41) + check(370); !strings.Contains(s, "30 de zile") {
		t.Fatal(s)
	}

	// Several at once make one message; one that a newer replaces is quiet;
	// a certificate renewed automatically is not announced at 30 days.
	report(file("a.ro", "/a.crt", 14*testDay, year), file("b.ro", "/b.crt", 2*testDay, year),
		file("c.ro", "/c.crt", testDay, year), file("c.ro", "/c-new.crt", 300*testDay, year),
		file("short.ro", "/s.crt", 20*testDay, 45*testDay), file("le.ro", "/le.crt", 30*testDay, 90*testDay))
	s := check(0)
	if !strings.Contains(s, "2 certificate SSL") || !strings.Contains(s, "a.ro") || !strings.Contains(s, "b.ro") ||
		strings.Contains(s, "c.ro") || strings.Contains(s, "short.ro") || strings.Contains(s, "le.ro") {
		t.Fatal(s)
	}
	if s := check(1.1); !strings.Contains(s, "le.ro") {
		t.Fatalf("not renewed when due: %q", s)
	}

	// "Never" (year 9999) is no negative number of days.
	never := file("never.ro", "/never.pem", 0, 0)
	never.NotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	r, _ := certscan.Load(m.CertReport)
	report(append(r.Certs, never)...)
	if s := check(1.1); s != "" {
		t.Fatal(s)
	}
	if _, body := e.get("/health"); !strings.Contains(body, "nu expiră") || strings.Contains(body, "-106") {
		t.Fatal("bad days for a certificate without end")
	}

	// The page, muting, and asking for a search.
	_, body := e.get("/health")
	if !strings.Contains(body, "/b.crt") || !strings.Contains(body, "înlocuit de altul") || strings.Contains(body, "Caută acum") {
		t.Fatal(body)
	}
	e.post("/health/certs/mute", url.Values{"key": {"file:/b.crt"}})
	if s := check(1); strings.Contains(s, "b.ro") {
		t.Fatal(s)
	}
	if err := m.MuteCert("file:/nope", true); err != store.ErrNotFound {
		t.Fatal(err)
	}
	os.WriteFile(m.CertRequest, nil, 0o600)
	if _, body := e.post("/health/certs/scan", url.Values{}); !strings.Contains(body, "Căutarea a pornit") || !strings.Contains(body, "Pornește alertele") {
		t.Fatal(body)
	}
	if b, _ := os.ReadFile(m.CertRequest); len(b) == 0 {
		t.Fatal("not requested")
	}
}

func TestCertWatchEdge(t *testing.T) {
	e := sslEnv(t)
	m := e.srv.Sites
	m.CertReport = filepath.Join(t.TempDir(), "certs.json")
	m.CheckSSL(context.Background())
	hosts, err := m.HealthHosts()
	if err != nil || len(hosts) == 0 {
		t.Fatal(err)
	}
	serve := func(cf bool, c health.Served) {
		t.Helper()
		r := health.Result{State: health.OK, Cloudflare: cf, Cert: &c}
		b, _ := json.Marshal(r)
		if _, err := m.Store.SaveHealthCheck(store.SiteHealth{SiteID: 1, Host: "shop.ro", State: health.OK, CheckedAt: time.Now(), Result: string(b)}); err != nil {
			t.Fatal(err)
		}
	}
	list := func() (out []sites.WatchedCert) {
		t.Helper()
		l, err := m.WatchedCerts()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range l {
			if c.Name == "shop.ro" {
				out = append(out, c)
			}
		}
		return out
	}
	l := list()
	if len(l) != 1 || l[0].Source != sites.CertPanel {
		t.Fatalf("%+v", l)
	}
	// Visitors get the panel's own: listed once.
	serve(false, health.Served{Hosts: l[0].Hosts, NotBefore: l[0].NotBefore, NotAfter: l[0].NotAfter})
	if l = list(); len(l) != 1 {
		t.Fatalf("%+v", l)
	}
	// Cloudflare shows its own; told about only when its renewal is late.
	now := time.Now().Truncate(time.Second)
	c := health.Served{Hosts: []string{"shop.ro", "*.shop.ro"}, Issuer: "Google Trust Services", NotBefore: now.Add(-65 * testDay), NotAfter: now.Add(25 * testDay)}
	serve(true, c)
	if l = list(); len(l) != 2 || l[0].Source != sites.CertEdge || !l[0].Cloudflare {
		t.Fatalf("%+v", l)
	}
	var notes []string
	m.Notify = func(s, b string) { notes = append(notes, s+b) }
	m.CheckCertDates(now)
	if len(notes) != 0 {
		t.Fatal(notes)
	}
	m.CheckCertDates(now.Add(10 * testDay))
	if len(notes) != 1 || !strings.Contains(notes[0], "Edge Certificates") {
		t.Fatal(notes)
	}

	// A client sees the certificates of their sites, never the server's files.
	r := certscan.Report{At: now, Certs: []certscan.Cert{{Paths: []string{"/etc/secret/x.crt"}, Name: "x.ro", NotBefore: now, NotAfter: now.Add(testDay)}}}
	if err := r.Write(m.CertReport); err != nil {
		t.Fatal(err)
	}
	e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}, "role": {"client"}, "sites": {"1"}})
	ion := e.as()
	ion.get("/login")
	ion.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	_, body := ion.get("/health")
	if !strings.Contains(body, "Google Trust Services") || strings.Contains(body, "/etc/secret") || strings.Contains(body, "Oprește alertele") {
		t.Fatal(body)
	}
	if code, _ := ion.post("/health/certs/mute", url.Values{"key": {"file:/etc/secret/x.crt"}}); code == 200 {
		t.Fatal("client may mute")
	}
}
