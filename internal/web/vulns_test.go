package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/gate"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/vulnscan"
)

func TestVulnerabilities(t *testing.T) {
	e := newEnv(t)
	e.login()
	m := e.srv.Sites
	m.OLS.SuspendedDir = t.TempDir()
	var admin, owner []string
	m.Notify = func(s, b string) {
		if !strings.Contains(s, "carantină") { // sent from another goroutine
			admin = append(admin, s+"\n"+b)
		}
	}
	m.NotifyUser = func(u store.User, s, b string) { owner = append(owner, u.Email+" "+s+"\n"+b) }
	down := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case down:
			http.Error(w, "x", http.StatusForbidden)
		case r.URL.Path == "/plugin/filer/":
			w.Write([]byte(`{"error":0,"data":{"link":"https://wordpress.org/plugins/filer/","closed":0,"vulnerability":[{"name":"Filer","operator":{"max_version":"6.9","max_operator":"lt"},
			 "source":[{"id":"CVE-2020-25213","name":"Filer RCE","link":"https://www.cve.org/x"}],"impact":{"cvss3":{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","score":"9.8"}}}]}}`))
		case strings.HasPrefix(r.URL.Path, "/core/"):
			w.Write([]byte(`{"error":0,"data":{"vulnerability":null}}`))
		case r.URL.Path == "/kev":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-1"}]}`))
		default:
			w.Write([]byte(`[]`))
		}
	}))
	defer ts.Close()
	m.VulnSources = &vulnscan.Sources{OSV: ts.URL, WPVuln: ts.URL, WPOrg: ts.URL, KEV: ts.URL + "/kev", EOL: ts.URL}

	e.post("/sites", url.Values{"domain": {"unu.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"doi.ro"}, "kind": {"static"}})
	hash, _ := auth.HashPassword("correct horse battery")
	uid, _ := m.Store.CreateUser("ion", hash, store.RoleClient)
	m.Store.SetUserSites(uid, []int64{1})
	m.Store.SetEmail(uid, "ion@unu.ro")
	wp := filepath.Join(e.root, "unu.ro", "public_html", "unu.ro")
	plugin := filepath.Join(wp, "wp-content/plugins/filer")
	ver := func(v string) {
		t.Helper()
		os.MkdirAll(plugin, 0o755)
		os.MkdirAll(filepath.Join(wp, "wp-includes"), 0o755)
		os.WriteFile(filepath.Join(wp, "wp-includes/version.php"), []byte("<?php $wp_version = '7.2';"), 0o644)
		os.WriteFile(filepath.Join(plugin, "filer.php"), []byte("<?php\n/*\nPlugin Name: Filer\nVersion: "+v+"\n*/"), 0o644)
	}
	ver("6.0")
	suspended := func() bool { t.Helper(); s, _ := m.Store.Site(1); return s.Suspended }
	op := func(name string, v url.Values) string {
		t.Helper()
		code, body := e.post("/sites/1/vulns/"+name, v)
		if code != 200 {
			t.Fatalf("%s: %d", name, code)
		}
		return body
	}

	if m.VulnDays() != 7 {
		t.Error("default days")
	}
	e.post("/vulns/settings", url.Values{"hour": {"2"}, "pause": {"1"}, "days": {"0"}})
	e.post("/vulns/scan", url.Values{})
	if !suspended() || len(admin) != 1 || len(owner) != 1 {
		t.Fatalf("suspended %v, admin %q, owner %q", suspended(), admin, owner)
	}
	for _, w := range []string{"ion@unu.ro ⛔ unu.ro a fost oprit", "Filer 6.0 → 6.9", "CVE-2020-25213", "Am remediat"} {
		if !strings.Contains(owner[0], w) {
			t.Errorf("owner's mail lacks %q:\n%s", w, owner[0])
		}
	}
	_, body := e.get("/vulns")
	for _, w := range []string{"<code>6.0</code>", "<code>6.9</code>", "downloads.wordpress.org/plugin/filer.zip", "oprit până la remediere", "Deblochează fără remediere"} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %q", w)
		}
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "/vulns#site-1") {
		t.Error("the site's page says nothing")
	}

	// It cannot be published while the problem is there; nothing is repeated.
	if _, body := e.post("/sites/1/suspend", url.Values{"on": {"0"}}); !suspended() || !strings.Contains(body, "vulnerabilități critice") {
		t.Error("started by hand")
	}
	if body := op("confirm", url.Values{}); !suspended() || !strings.Contains(body, "încă vulnerabil") {
		t.Error("confirmed without a fix")
	}
	// Nor by hiding the file from the scan.
	if os.Getuid() != 0 {
		os.Chmod(plugin, 0)
		op("confirm", url.Values{})
		os.Chmod(plugin, 0o755)
		if !suspended() {
			t.Error("confirmed by hiding the plugin")
		}
	}
	// Nor when the database does not answer.
	ver("6.9")
	down = true
	if body := op("confirm", url.Values{}); !suspended() || !strings.Contains(body, "nu a fost completă") {
		t.Error("confirmed blindly")
	}
	down = false
	if len(admin) != 1 || len(owner) != 1 {
		t.Errorf("repeated: %q %q", admin, owner)
	}
	// A mail quarantine meanwhile keeps the site stopped after the fix.
	qid, err := m.QuarantineSite(t.Context(), 1, "spam", "")
	if err != nil {
		t.Fatal(err)
	}
	op("confirm", url.Values{})
	if _, err := m.Store.ActiveVulnBlock(1); err == nil || !suspended() {
		t.Error("the quarantine was ignored")
	}
	if _, err := m.ReleaseQuarantine(t.Context(), qid, "admin", "", sites.ReleaseDelete); err != nil || suspended() {
		t.Errorf("not started after both ended: %v", err)
	}

	// The admin may take the risk; the client may not.
	ver("6.0")
	op("scan", url.Values{})
	if !suspended() {
		t.Fatal("not paused again")
	}
	if op("release", url.Values{}); !suspended() {
		t.Error("released without a reason")
	}
	op("release", url.Values{"note": {"corectat manual"}})
	op("scan", url.Values{})
	if suspended() {
		t.Error("an accepted risk pauses the site")
	}
	op("unaccept", url.Values{"component": {"wp-plugin|filer|public_html/unu.ro/wp-content/plugins/filer"}})

	// Only reported when the pause is off.
	e.post("/vulns/settings", url.Values{"hour": {"3"}})
	if m.VulnPause() || m.VulnHour() != 3 {
		t.Error("settings not saved")
	}
	op("scan", url.Values{})
	if suspended() {
		t.Error("paused although turned off")
	}

	// The days to update in: open to people, closed to the rest.
	e.post("/sites/1/hosts", url.Values{"host": {"blog.unu.ro"}})
	conf := func(slug string) string {
		b, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_"+slug+".conf"))
		return string(b)
	}
	e.post("/vulns/settings", url.Values{"hour": {"3"}, "pause": {"1"}, "days": {"7"}})
	admin, owner = nil, nil
	op("scan", url.Values{})
	b, err := m.Store.ActiveVulnBlock(1)
	if err != nil || suspended() || !b.Open() || time.Until(b.OpenUntil) < 6*24*time.Hour || !strings.Contains(conf("unu_ro"), "hpanel_gate=") || strings.Contains(conf("doi_ro"), "hpanel_gate") {
		t.Fatalf("not guarded: %+v %v", b, err)
	}
	if list, _ := m.Store.SiteHosts(1); len(list) == 1 && !strings.Contains(conf("unu_ro-h1"), "hpanel_gate=") {
		t.Error("the other domain is not guarded")
	}
	if len(owner) != 1 || !strings.Contains(owner[0], "de rezolvat până la") || len(admin) != 1 || !strings.Contains(admin[0], "Închis pentru boți") {
		t.Errorf("messages: %q %q", admin, owner)
	}
	if body := op("confirm", url.Values{}); !strings.Contains(body, "încă vulnerabil") {
		t.Error("confirmed without a fix")
	}
	hosts, _ := m.HealthHosts()
	for _, h := range hosts {
		if h.Stopped != (h.SiteID == 1) {
			t.Errorf("health check of %s: stopped=%v", h.Host, h.Stopped)
		}
	}
	ask := func(host, method, path, form string) (int, string, []*http.Cookie) {
		t.Helper()
		r, _ := http.NewRequest(method, e.url+path, strings.NewReader(form))
		r.Host = host
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out), resp.Cookies()
	}
	if code, _, _ := ask("doi.ro", "GET", gate.Path+"question", ""); code != 404 {
		t.Error("a question for an open site")
	}
	if code, body, _ := ask("unu.ro", "POST", gate.Path, "x=1"); code != 503 || body != gate.Page {
		t.Errorf("page: %d", code)
	}
	_, q, _ := ask("www.unu.ro", "GET", gate.Path+"question", "")
	a := 0
	for !gate.Check(b.GateKey, "www.unu.ro", q, strconv.Itoa(a), time.Now()) {
		if a++; a > 10_000_000 {
			t.Fatal("no answer: " + q)
		}
	}
	form := "q=" + url.QueryEscape(q) + "&a="
	if code, _, c := ask("www.unu.ro", "POST", gate.Path+"answer", form+"x"); code != 403 || len(c) != 0 {
		t.Error("wrong answer accepted")
	}
	if code, _, c := ask("www.unu.ro", "POST", gate.Path+"answer", form+strconv.Itoa(a)); code != 200 || len(c) != 1 || !strings.Contains(conf("unu_ro"), c[0].Value) {
		t.Errorf("right answer: %d %v", code, c)
	}

	// Over: stopped. An admin may give the days again; the fix ends it all.
	admin = nil
	m.Store.SetVulnBlockOpen(b.ID, time.Now().Add(-time.Minute), b.GateKey)
	if err := m.VulnWindows(t.Context()); err != nil || !suspended() || len(admin) != 1 || !strings.Contains(admin[0], "termenul") {
		t.Fatalf("not stopped: %v %q", err, admin)
	}
	m.VulnWindows(t.Context())
	if !suspended() {
		t.Error("opened again by itself")
	}
	op("reopen", url.Values{})
	if suspended() {
		t.Error("not opened again")
	}
	ver("6.9")
	op("confirm", url.Values{})
	if _, err := m.Store.ActiveVulnBlock(1); err == nil || suspended() || strings.Contains(conf("unu_ro"), "hpanel_gate") {
		t.Error("still guarded after the fix")
	}
	// A site stopped before there were any days gets them, unless somebody
	// stopped it by hand.
	m.Store.AddVulnBlock(1, "x", false)
	m.Store.SetSiteSuspended(1, true)
	m.VulnWindows(t.Context())
	if b, _ := m.Store.ActiveVulnBlock(1); suspended() || !b.Open() {
		t.Error("an old block is not opened")
	}
	// Stopped by hand meanwhile: stays so after the fix.
	e.post("/sites/1/suspend", url.Values{"on": {"1"}})
	op("confirm", url.Values{})
	if _, err := m.Store.ActiveVulnBlock(1); err == nil || !suspended() {
		t.Error("the fix started a site stopped by hand")
	}

	e.post("/logout", url.Values{})
	e.get("/login")
	m.Store.SetEmail(uid, "")
	e.post("/login", url.Values{"username": {"ion"}, "password": {"correct horse battery"}})
	_, body = e.get("/vulns")
	if !strings.Contains(body, "unu.ro") || strings.Contains(body, "doi.ro") || strings.Contains(body, "Acceptă riscul") {
		t.Error("client's page")
	}
	for _, o := range []string{"release", "reopen", "accept", "unaccept"} {
		if code, _ := e.post("/sites/1/vulns/"+o, url.Values{"note": {"x"}}); code != 403 {
			t.Errorf("client may %s: %d", o, code)
		}
	}
	if code, _ := e.post("/sites/2/vulns/scan", url.Values{}); code != 404 {
		t.Errorf("someone else's site: %d", code)
	}
}
