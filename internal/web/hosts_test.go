package web

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/gitsync"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func (e *env) read(p ...string) string {
	b, _ := os.ReadFile(filepath.Join(append([]string{e.root}, p...)...))
	return string(b)
}

func (e *env) conff(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.conf, name))
	return string(b)
}

// oldSite makes a site look like one from before public_html/<domain>.
func (e *env) oldSite(id int64, domain, file, content string) {
	e.t.Helper()
	os.RemoveAll(filepath.Join(e.root, domain, "public_html", domain))
	os.WriteFile(filepath.Join(e.root, domain, "public_html", file), []byte(content), 0o644)
	if err := e.srv.Store.SetDomainDir(id, false); err != nil {
		e.t.Fatal(err)
	}
	if err := e.srv.Sites.Apply(); err != nil {
		e.t.Fatal(err)
	}
}

func TestSubdomains(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"edoc.md"}, "kind": {"php"}, "panel_alias": {"1"}})
	if !strings.Contains(e.read("edoc.md/public_html/edoc.md/index.html"), "<h1>edoc.md</h1>") {
		t.Fatal("no directory for the domain")
	}
	if c := e.conff("vhosts/site_edoc_md.conf"); !strings.Contains(c, "$VH_ROOT/public_html/edoc.md\n") {
		t.Fatalf("docRoot:\n%s", c)
	}
	if _, body := e.get("/sites"); !strings.Contains(body, `id="new-sub"`) || !strings.Contains(body, "<option>edoc.md</option>") {
		t.Fatal("no subdomain dialog")
	}
	_, body := e.post("/sites/subdomain", url.Values{"name": {" Sub "}, "parent": {"edoc.md"}})
	if !strings.Contains(body, "Subdomeniu creat: sub.edoc.md, cu folderul public_html/sub.edoc.md") {
		t.Fatal("not created")
	}
	if e.read("edoc.md/public_html/sub.edoc.md/index.html") == "" {
		t.Fatal("no directory for the subdomain")
	}
	c := e.conff("vhosts/site_edoc_md-h1.conf")
	for _, want := range []string{"$VH_ROOT/public_html/sub.edoc.md\n", "extprocessor lsphp_edoc_md-h1 {", "logs/sub.edoc.md-access.log", `open_basedir "` + filepath.Join(e.root, "edoc.md") + `/:/tmp/"`} {
		if !strings.Contains(c, want) {
			t.Fatalf("missing %q:\n%s", want, c)
		}
	}
	if m := e.conff("main.conf"); !strings.Contains(m, "site_edoc_md-h1 sub.edoc.md\n") || !strings.Contains(m, "vhRoot                  "+filepath.Join(e.root, "edoc.md")+"\n  configFile              "+e.conf+"/vhosts/site_edoc_md-h1.conf") {
		t.Fatalf("main.conf:\n%s", m)
	}
	// Names in use, whoever has them.
	for _, n := range []string{"sub", "sub.edoc.md", "www", "panel", "webmail", "bad_name", ""} {
		if _, body := e.post("/sites/subdomain", url.Values{"name": {n}, "parent": {"edoc.md"}}); strings.Contains(body, "Subdomeniu creat") {
			t.Fatalf("%q accepted", n)
		}
	}
	if _, body := e.post("/sites", url.Values{"domain": {"sub.edoc.md"}, "kind": {"static"}}); !strings.Contains(body, "deja folosit de site-ul edoc.md") {
		t.Fatal("a site took the subdomain's name")
	}
	if _, body := e.post("/sites/subdomain", url.Values{"name": {"x"}, "parent": {"google.com"}}); !strings.Contains(body, "alege domeniul") {
		t.Fatal("foreign parent accepted")
	}

	// Another domain, with www., and a subdomain of it.
	e.post("/sites/1/hosts", url.Values{"host": {"alt.md"}})
	e.post("/sites/subdomain", url.Values{"name": {"shop"}, "parent": {"alt.md"}})
	m := e.conff("main.conf")
	if !strings.Contains(m, "site_edoc_md-h2 alt.md, www.alt.md\n") || !strings.Contains(m, "site_edoc_md-h3 shop.alt.md\n") {
		t.Fatalf("main.conf:\n%s", m)
	}
	for _, p := range []string{"/", "/sites", "/sites/1", "/sites/1/files?p=public_html", "/sites/1/logs?host=sub.edoc.md"} {
		if code, body := e.get(p); code != 200 || !strings.Contains(body, "sub.edoc.md") || !strings.Contains(body, "</html>") {
			t.Fatalf("%s: %d, subdomain not shown", p, code)
		}
	}
	// The file manager keeps the directories the domains are served from.
	for _, p := range []string{"public_html", "public_html/edoc.md", "public_html/sub.edoc.md/"} {
		if _, body := e.post("/sites/1/files/delete", url.Values{"dir": {"public_html"}, "path": {p}}); !strings.Contains(body, "folderul unui domeniu") {
			t.Fatalf("%s deleted", p)
		}
	}
	// Deleted another way (SFTP): back at the next change.
	os.RemoveAll(filepath.Join(e.root, "edoc.md/public_html/sub.edoc.md"))
	e.post("/sites/1/restart", url.Values{})
	if _, err := os.Stat(filepath.Join(e.root, "edoc.md/public_html/sub.edoc.md")); err != nil {
		t.Fatal(err)
	}

	// Suspending the site stops them all.
	e.srv.Sites.OLS.SuspendedDir = t.TempDir()
	e.post("/sites/1/suspend", url.Values{"on": {"1"}})
	if strings.Contains(e.conff("vhosts/site_edoc_md-h1.conf"), "lsphp") {
		t.Fatal("subdomain still served")
	}
	e.post("/sites/1/suspend", url.Values{"on": {"0"}})

	// One domain at a time. Host 1 = sub.edoc.md, 2 = alt.md, 3 = shop.alt.md.
	served := func() (on string) {
		t.Helper()
		for i, f := range []string{"site_edoc_md", "site_edoc_md-h1", "site_edoc_md-h2", "site_edoc_md-h3"} {
			if strings.Contains(e.conff("vhosts/"+f+".conf"), "lsphp") {
				on += strconv.Itoa(i)
			}
		}
		return on
	}
	step := func(host, on, want, said string) {
		t.Helper()
		_, body := e.post("/sites/1/suspend", url.Values{"on": {on}, "host": {host}})
		if got := served(); got != want || !strings.Contains(body, said) {
			t.Fatalf("host %q on=%s: served %q, want %q; %q shown: %v", host, on, got, want, said, strings.Contains(body, said))
		}
	}
	step("1", "1", "023", "sub.edoc.md e oprit")
	step("0", "1", "23", "2 domenii oprite")
	step("99", "1", "23", "nu mai e în acest site")
	if _, body := e.post("/sites/1/restart", url.Values{"host": {"1"}}); !strings.Contains(body, "sub.edoc.md e oprit: pornește-l") {
		t.Fatal("a stopped domain restarted")
	}
	step("2", "1", "3", "3 domenii oprite")
	step("3", "1", "", "shop.alt.md e oprit") // the last one: the whole site
	if x, _ := e.srv.Store.Site(1); !x.Suspended {
		t.Fatal("no domain runs and the site is not stopped")
	}
	step("1", "0", "1", "3 domenii oprite") // only the chosen one starts
	step("", "0", "0123", "cu toate subdomeniile lui")

	// A restart gives new PHP processes to the chosen domain only.
	sock := func(f string) string {
		_, c, _ := strings.Cut(e.conff("vhosts/"+f+".conf"), "address")
		c, _, _ = strings.Cut(c, "\n")
		return c
	}
	all := []string{"site_edoc_md", "site_edoc_md-h1", "site_edoc_md-h2"}
	for _, x := range []struct{ host, want string }{{"0", "0"}, {"1", "1"}, {"", "012"}} {
		var before []string
		for _, f := range all {
			before = append(before, sock(f))
		}
		e.post("/sites/1/restart", url.Values{"host": {x.host}})
		got := ""
		for i, f := range all {
			if sock(f) != before[i] {
				got += strconv.Itoa(i)
			}
		}
		if got != x.want {
			t.Fatalf("restart of %q changed %q, want %q", x.host, got, x.want)
		}
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, `id="overview-domains"`) || strings.Count(body, "Toate domeniile") != 2 {
		t.Fatal("the overview or the menus lack the domains")
	}

	if _, body := e.post("/sites/1/hosts/2/delete", url.Values{}); !strings.Contains(body, "șterge întâi subdomeniul shop.alt.md") {
		t.Fatal("parent deleted before its subdomain")
	}
	e.post("/sites/1/hosts/3/delete", url.Values{})
	e.post("/sites/1/hosts/2/delete", url.Values{"files": {"1"}})
	if e.read("edoc.md/public_html/shop.alt.md/index.html") == "" {
		t.Fatal("files deleted without being asked")
	}
	if _, err := os.Stat(filepath.Join(e.root, "edoc.md/public_html/alt.md")); err == nil {
		t.Fatal("files left")
	}
	if m := e.conff("main.conf"); strings.Contains(m, "alt.md") {
		t.Fatalf("still served:\n%s", m)
	}
	// The site's files are there again after re-adding.
	os.WriteFile(filepath.Join(e.root, "edoc.md/public_html/shop.alt.md/index.html"), []byte("mine"), 0o644)
	e.post("/sites/1/hosts", url.Values{"host": {"shop.alt.md"}})
	if e.read("edoc.md/public_html/shop.alt.md/index.html") != "mine" {
		t.Fatal("existing files overwritten")
	}
}

// Subdomains of a site that is not PHP are static.
func TestSubdomainOfApp(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"proxy"}, "upstream": {"127.0.0.1:3000"}})
	e.post("/sites/subdomain", url.Values{"name": {"docs"}, "parent": {"app.ro"}})
	c := e.conff("vhosts/site_app_ro-h1.conf")
	if strings.Contains(c, "3000") || strings.Contains(c, "lsphp") || !strings.Contains(c, "public_html/docs.app.ro") {
		t.Fatalf("%s", c)
	}
	if m := e.conff("main.conf"); !strings.Contains(m, "vhosts/site_app_ro-h1.conf\n  allowSymbolLink         1\n  enableScript            0") {
		t.Fatalf("scripts enabled:\n%s", m)
	}
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/docs.app.ro/.env"}, "content": {"A=1"}})
	if e.read("app.ro/private_html/din_public/docs.app.ro/.env") != "A=1" {
		t.Fatal("secret of the subdomain not moved")
	}
	if c := e.conff("vhosts/site_app_ro-h1.conf"); !strings.Contains(c, "^/+.env$") {
		t.Fatalf("link not refused:\n%s", c)
	}
}

func TestHostDNSAndSSL(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.hosts = map[string]string{"panel.host.ro": ""}
	e.get("/settings")
	e.post("/settings", url.Values{"section": {"cloudflare"}, "cf_token": {"tok-1234567890"}})
	e.post("/sites", url.Values{"domain": {"multi.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	e.post("/sites/subdomain", url.Values{"name": {"blog"}, "parent": {"multi.ro"}})
	if e.dns.records["blog.multi.ro"] != "203.0.113.7" || e.dns.records["www.blog.multi.ro"] != "" {
		t.Fatalf("%v", e.dns.records)
	}
	if _, body := e.get("/settings"); !strings.Contains(body, "/sites/1/hosts/1/ssl") {
		t.Fatal("subdomain without a certificate not listed")
	}
	// Asked for the subdomain, the certificate is the domain's, wildcard.
	e.post("/sites/1/hosts/1/ssl", url.Values{})
	if !slices.Equal(e.ssl.domains, []string{"multi.ro", "*.multi.ro"}) || e.ssl.opt.CloudflareToken == "" {
		t.Fatalf("%v", e.ssl.domains)
	}
	if c := e.conff("vhosts/site_multi_ro-h1.conf"); !strings.Contains(c, "/multi.ro/fullchain.pem") {
		t.Fatalf("%s", c)
	}
	// A new subdomain has HTTPS from the start.
	e.post("/sites/subdomain", url.Values{"name": {"api"}, "parent": {"multi.ro"}})
	if c := e.conff("vhosts/site_multi_ro-h2.conf"); !strings.Contains(c, "/multi.ro/fullchain.pem") {
		t.Fatalf("%s", c)
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "certificatul lui multi.ro") {
		t.Fatal("shared certificate not shown")
	}
	calls := len(e.ssl.calls)
	e.srv.Sites.CheckSSL(t.Context())
	if len(e.ssl.calls) != calls {
		t.Fatalf("certificate asked for a covered host: %v", e.ssl.domains)
	}

	// Another domain is issued by itself, www. left out without DNS.
	e.hosts = map[string]string{"www.alt.ro": "", "panel.host.ro": ""}
	e.dns.noZone = []string{"alt.ro"}
	e.post("/sites/1/hosts", url.Values{"host": {"alt.ro"}})
	e.srv.Sites.CheckSSL(t.Context())
	if !slices.Equal(e.ssl.domains, []string{"alt.ro"}) {
		t.Fatalf("automatic: %v", e.ssl.domains)
	}
	if e.dns.records["alt.ro"] != "" {
		t.Fatal("DNS made without being asked")
	}

	e.post("/sites/1/hosts/1/delete", url.Values{})
	if e.dns.records["blog.multi.ro"] != "" || !slices.Contains(e.ssl.forgot, "blog.multi.ro") {
		t.Fatalf("left behind: %v %v", e.dns.records, e.ssl.forgot)
	}
	e.post("/sites/1/delete", url.Values{"confirm": {"multi.ro"}})
	if len(e.dns.records) != 0 || !slices.Contains(e.ssl.forgot, "alt.ro") {
		t.Fatalf("site deletion left: %v %v", e.dns.records, e.ssl.forgot)
	}
	if m, _ := e.srv.Store.AllSiteHosts(); len(m) != 0 {
		t.Fatal("hosts left")
	}
}

// A site from before: its files move, with what the panel knows about them.
func TestUseDomainDir(t *testing.T) {
	gitsync.AllowFile = true
	defer func() { gitsync.AllowFile = false }()
	e := newEnv(t)
	e.srv.Sites.Git = &gitsync.Git{Home: t.TempDir()}
	e.srv.Sites.GitWork = t.TempDir()
	e.login()
	e.post("/sites", url.Values{"domain": {"old.ro"}, "kind": {"php"}})
	e.oldSite(1, "old.ro", "index.php", "main")
	e.post("/sites/subdomain", url.Values{"name": {"sub"}, "parent": {"old.ro"}})
	if c := e.conff("vhosts/site_old_ro.conf"); !strings.Contains(c, "$VH_ROOT/public_html\n") || !strings.Contains(c, "^/+sub.old.ro(/|$)") {
		t.Fatalf("%s", c)
	}
	repo := t.TempDir()
	os.WriteFile(filepath.Join(repo, "index.php"), []byte("git"), 0o644)
	gitRun(t, repo, "init", "-q", "-b", "main")
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "1")
	e.post("/sites/1/git", url.Values{"url": {"file://" + repo}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html"}, "keep": {""}, "interval": {"0"}})
	if _, err := e.srv.Sites.DeployGit(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if e.read("old.ro/public_html/index.php") != "git" || e.read("old.ro/public_html/sub.old.ro/index.html") == "" {
		t.Fatal("the deploy touched the subdomain")
	}
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/.env"}, "content": {"A=1"}})
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/sub.old.ro/.env"}, "content": {"B=1"}})
	os.MkdirAll(filepath.Join(e.root, "old.ro/public_html/.well-known"), 0o755)
	e.post("/sites/1/cron", url.Values{"schedule": {"* * * * *"}, "command": {"php public_html/cron.php"}})

	// Files in the way: refused, nothing moved.
	os.MkdirAll(filepath.Join(e.root, "old.ro/public_html/old.ro"), 0o755)
	os.WriteFile(filepath.Join(e.root, "old.ro/public_html/old.ro/x"), nil, 0o644)
	if _, body := e.post("/sites/1/domain-dir", url.Values{}); !strings.Contains(body, "are fișiere") || e.read("old.ro/public_html/index.php") != "git" {
		t.Fatal("not refused")
	}
	os.RemoveAll(filepath.Join(e.root, "old.ro/public_html/old.ro"))

	_, body := e.post("/sites/1/domain-dir", url.Values{})
	if !strings.Contains(body, "sunt acum în public_html/old.ro") || !strings.Contains(body, "Verifică job-urile cron") {
		t.Fatal("no confirmation")
	}
	ents, _ := os.ReadDir(filepath.Join(e.root, "old.ro/public_html"))
	if len(ents) != 2 {
		t.Fatalf("%v", ents)
	}
	for p, want := range map[string]string{"public_html/old.ro/index.php": "git", "public_html/old.ro/.env": "A=1", "public_html/sub.old.ro/.env": "B=1",
		"private_html/din_public/old.ro/.env": "A=1", "private_html/din_public/sub.old.ro/.env": "B=1", "private_html/din_public/.env": ""} {
		if got := e.read("old.ro", p); got != want {
			t.Fatalf("%s: %q", p, got)
		}
	}
	site, _ := e.srv.Store.Site(1)
	for _, x := range e.srv.Sites.Secrets(site) {
		if x.Gone || x.NoLink || !strings.HasSuffix(x.Path, "old.ro/.env") {
			t.Fatalf("%+v", x)
		}
	}
	if c := e.conff("vhosts/site_old_ro.conf"); !strings.Contains(c, "$VH_ROOT/public_html/old.ro\n") || strings.Contains(c, "sub.old.ro") {
		t.Fatalf("%s", c)
	}
	if _, err := e.srv.Sites.DeployGit(t.Context(), 1); err != nil || e.read("old.ro/public_html/old.ro/.env") != "A=1" {
		t.Fatal("deploy after the move", err)
	}
	if _, body := e.post("/sites/1/domain-dir", url.Values{}); !strings.Contains(body, "folosește deja") {
		t.Fatal("moved twice")
	}
}

// A failure half way puts everything back.
func TestUseDomainDirUndo(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"old.ro"}, "kind": {"php"}})
	e.oldSite(1, "old.ro", "index.php", "main")
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/.env"}, "content": {"A=1"}})
	// A file where the secret's new directory should be.
	os.WriteFile(filepath.Join(e.root, "old.ro/private_html/din_public/old.ro"), nil, 0o644)
	e.post("/sites/1/domain-dir", url.Values{})
	site, _ := e.srv.Store.Site(1)
	if site.DomainDir || e.read("old.ro/public_html/index.php") != "main" || e.read("old.ro/public_html/.env") != "A=1" {
		t.Fatal("not undone")
	}
	if l := e.srv.Sites.Secrets(site); len(l) != 1 || l[0].NoLink || l[0].Gone {
		t.Fatalf("%+v", l)
	}
	if _, err := os.Stat(filepath.Join(e.root, "old.ro/public_html/old.ro")); err == nil {
		t.Fatal("directory left")
	}
}

// Clients: subdomains of their own sites only, and no other domains.
func TestSubdomainClient(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"mine.ro"}, "kind": {"static"}})
	e.post("/sites", url.Values{"domain": {"other.ro"}, "kind": {"static"}})
	e.post("/sites/1/hosts", url.Values{"host": {"extra.ro"}})
	hash, _ := auth.HashPassword("client password 1")
	uid, err := e.srv.Store.CreateUser("ion", hash, store.RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Store.SetUserSites(uid, []int64{1})
	e.post("/logout", url.Values{})
	e.post("/login", url.Values{"username": {"ion"}, "password": {"client password 1"}})
	e.get("/sites")
	if _, body := e.post("/sites/subdomain", url.Values{"name": {"a"}, "parent": {"mine.ro"}}); !strings.Contains(body, "Subdomeniu creat") {
		t.Fatal("own subdomain refused")
	}
	if _, body := e.post("/sites/subdomain", url.Values{"name": {"a"}, "parent": {"other.ro"}}); strings.Contains(body, "Subdomeniu creat") {
		t.Fatal("subdomain of someone else's site")
	}
	if code, _ := e.post("/sites/1/hosts", url.Values{"host": {"new.ro"}}); code != 403 {
		t.Fatalf("client added a domain: %d", code)
	}
	if code, _ := e.post("/sites/1/hosts/1/delete", url.Values{}); code != 403 {
		t.Fatalf("client deleted a domain: %d", code)
	}
	if _, body := e.post("/sites/1/hosts/2/delete", url.Values{}); !strings.Contains(body, "scos din site") {
		t.Fatal("own subdomain not deleted")
	}
}
