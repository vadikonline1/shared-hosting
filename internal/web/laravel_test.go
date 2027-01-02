package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gitsync"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// laravelEnv is a panel whose sites can run commands: a fake Composer and
// artisan, and a web server that serves what the panel configured.
type laravelEnv struct {
	*env
	mu      sync.Mutex
	scripts []string
	fail    string // scripts with this text fail
	appDB   string // what the application answers about its database
}

func (l *laravelEnv) ran() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.scripts, "\n")
}

func (l *laravelEnv) reset(fail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scripts, l.fail = nil, fail
}

func (l *laravelEnv) project(dir, env string) {
	l.put(dir+"/artisan", "#!/usr/bin/env php")
	l.put(dir+"/composer.json", `{"require":{"php":"^8.2","laravel/framework":"^12.0"}}`)
	l.put(dir+"/public/index.php", "home")
	l.put(dir+"/.env.example", "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=\nAPP_DEBUG=true\nAPP_URL=http://localhost\n\nDB_CONNECTION=sqlite\n# DB_HOST=127.0.0.1\n")
	if env != "" {
		l.put(dir+"/.env", env)
	}
}

var cdRe = regexp.MustCompile(`(?m)^cd '([^']+)'`)

func newLaravelEnv(t *testing.T) *laravelEnv {
	l := &laravelEnv{env: newEnv(t)}
	m := l.srv.Sites
	m.SiteDB = func(name, user, pass string) (*sql.DB, error) {
		if user == "nobody" {
			return nil, errors.New("Access denied")
		}
		return sql.Open("sqlite", ":memory:")
	}
	phar := filepath.Join(t.TempDir(), "composer.phar")
	os.WriteFile(phar, []byte("phar"), 0o644) // fresh: not downloaded
	m.Composer = &laravel.Composer{Dir: filepath.Dir(phar), URL: "http://127.0.0.1:1/"}
	m.RunSite = func(_ context.Context, s *store.Site, script string, out io.Writer) error {
		l.mu.Lock()
		l.scripts = append(l.scripts, script)
		fail := l.fail
		l.mu.Unlock()
		dir := path.Join(s.Domain, cdRe.FindStringSubmatch(script)[1])
		if err := exec.Command("bash", "-n", "-c", script).Run(); err != nil {
			t.Errorf("script: %v\n%s", err, script)
		}
		if fail != "" && strings.Contains(script, fail) {
			fmt.Fprintln(out, "\x1b[31mboom\x1b[0m")
			return errors.New("cod 1")
		}
		fmt.Fprintln(out, "gata")
		if strings.Contains(script, `copy.php" copy`) {
			fmt.Fprintln(out, `hpanel-import:{"tables":2,"rows":7}`)
		}
		if strings.Contains(script, "hpanel-db:") {
			fmt.Fprintln(out, l.appDB)
		}
		switch {
		case strings.Contains(script, "create-project"):
			l.project(dir+"/app", "")
			l.put(dir+"/app/vendor/autoload.php", "")
		case strings.Contains(script, "composer.phar\" install"):
			l.put(dir+"/vendor/autoload.php", "")
		}
		return nil
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := l.srv.Store.Site(1)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		web := s.WebRoot()
		hosts, _ := l.srv.Store.SiteHosts(1)
		for _, h := range hosts {
			if h.Host == r.Host {
				web = h.WebRoot()
			}
		}
		p := filepath.Join(l.root, s.Domain, web, path.Clean(r.URL.Path))
		if r.URL.Path == "/" {
			p += "/index.php"
		}
		b, err := os.ReadFile(p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(web.Close)
	m.WebAddr = strings.TrimPrefix(web.URL, "http://")
	l.login()
	return l
}

// wait waits for the running operation and returns the page.
func (l *laravelEnv) wait() string {
	l.t.Helper()
	for range 400 {
		if _, st := l.get("/sites/1/laravel/state"); strings.Contains(st, `"running":false`) {
			_, body := l.get("/sites/1/laravel")
			return body
		}
		time.Sleep(25 * time.Millisecond)
	}
	l.t.Fatal("still running")
	return ""
}

func (l *laravelEnv) op(op string, v url.Values) string {
	l.t.Helper()
	if v.Get("host") == "" {
		v.Set("host", "app.ro")
	}
	_, body := l.post("/sites/1/laravel/"+op, v)
	return body
}

func (l *laravelEnv) envFile(domain string) *laravel.Env {
	return laravel.ParseEnv(l.read("app.ro/public_html/" + domain + "/.env"))
}

func TestLaravelInstall(t *testing.T) {
	l := newLaravelEnv(t)
	if _, body := l.get("/sites"); !strings.Contains(body, `name="kind" value="laravel"`) {
		t.Fatal("Laravel is not offered for a new site")
	}
	if _, body := l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"laravel"}}); !strings.Contains(body, "Site creat") {
		t.Fatal(body)
	}
	body := l.wait()
	s, _ := l.srv.Store.Site(1)
	if s.CMS != "laravel" || s.WebDir != "public" || !strings.Contains(body, "Instalarea Laravel în app.ro: gata") || !strings.Contains(body, "(HTTP 200)") {
		t.Fatalf("%q %q\n%s", s.CMS, s.WebDir, body)
	}
	e := l.envFile("app.ro")
	if d := e.DB(); d.Driver != "mysql" || d.Name != "app_ro_app" || d.Password == "" || e.Get("APP_KEY") == "" || e.Get("APP_DEBUG") != "false" || e.Get("APP_ENV") != "production" || e.Get("APP_URL") != "https://app.ro" {
		t.Errorf("%s", e)
	}
	if strings.Contains(l.ran(), e.DB().Password) || !strings.Contains(l.ran(), "migrate --force") {
		t.Error(l.ran())
	}
	if l.read("app.ro/public_html/app.ro/index.html") != "" {
		t.Error("the welcome page is still there")
	}
	vhost, _ := os.ReadFile(filepath.Join(l.conf, "vhosts", "site_app_ro.conf"))
	if !strings.Contains(string(vhost), "public_html/app.ro/public\n") {
		t.Errorf("public/ is not the document root:\n%s", vhost)
	}
	if _, body := l.get("/sites/1"); !strings.Contains(body, "Laravel · PHP") || strings.Contains(body, "WordPress e instalat") {
		t.Error("the site's page")
	}

	// Commands, and nothing outside the list.
	l.reset("")
	l.op("migrate", url.Values{})
	if body := l.wait(); !strings.Contains(body, "Rulează migrările în app.ro: gata") || !strings.Contains(l.ran(), "cd 'public_html/app.ro'") {
		t.Error(body)
	}
	if body := l.op("rm -rf", url.Values{}); !strings.Contains(body, "operație necunoscută") {
		t.Error("unknown command")
	}
	l.reset("artisan down")
	l.op("down", url.Values{})
	if body := l.wait(); !strings.Contains(body, "a eșuat: cod 1: boom") {
		t.Error("failure not shown")
	}
	l.reset("")

	// Scheduler and queue.
	jobs := func() int {
		n := 0
		js, _ := l.srv.Store.CronJobs(1)
		for _, j := range js {
			if j.Enabled {
				n++
			}
		}
		return n
	}
	for range 2 {
		l.op("schedule", url.Values{"on": {"1"}})
	}
	l.op("queue-worker", url.Values{"on": {"1"}})
	if js, _ := l.srv.Store.CronJobs(1); len(js) != 2 || jobs() != 2 || !strings.HasPrefix(js[0].Command, "cd 'public_html/app.ro' && php artisan schedule:run") {
		t.Errorf("%+v", js)
	}
	l.op("schedule", url.Values{"on": {"0"}})
	if jobs() != 1 {
		t.Error("still scheduled")
	}

	// Installing again would mix two projects.
	if l.op("install", url.Values{}); !strings.Contains(l.wait(), "are deja fișiere") {
		t.Error("installed over a project")
	}

	// Emptying the domain forgets the project.
	if _, body := l.post("/sites/1/hosts/0/empty", url.Values{"confirm": {"app.ro"}}); !strings.Contains(body, "golit") {
		t.Fatal(body)
	}
	if s, _ := l.srv.Store.Site(1); s.WebDir != "" || s.CMS != "" || jobs() != 0 {
		t.Errorf("%q %q %d", s.WebDir, s.CMS, jobs())
	}
}

func TestLaravelInstallFails(t *testing.T) {
	l := newLaravelEnv(t)
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	l.reset("create-project")
	l.op("install", url.Values{})
	if body := l.wait(); !strings.Contains(body, "a eșuat: Composer: cod 1: boom") {
		t.Error(body)
	}
	if s, _ := l.srv.Store.Site(1); s.WebDir != "" || l.dbNames(1) != "" || l.read("app.ro/public_html/app.ro/index.html") == "" {
		t.Error("a failed install left something")
	}
	if ents, _ := os.ReadDir(filepath.Join(l.root, "app.ro/tmp")); len(ents) != 0 {
		t.Error(ents)
	}
}

func TestLaravelSetup(t *testing.T) {
	l := newLaravelEnv(t)
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	l.post("/sites/subdomain", url.Values{"name": {"api"}, "parent": {"app.ro"}})
	old := "APP_KEY=base64:old\nAPP_DEBUG=true\nAPP_URL=https://app.ro\nDB_CONNECTION=mysql\nDB_DATABASE=x\nDB_USERNAME=nobody\nDB_PASSWORD=p\n"
	l.project("app.ro/public_html/app.ro/shop", old)
	l.project("app.ro/public_html/api.app.ro", "")
	if _, body := l.get("/sites/1"); !strings.Contains(body, "Am găsit un proiect Laravel în app.ro, api.app.ro") {
		t.Error("not announced")
	}
	_, body := l.get("/sites/1/laravel")
	if !strings.Contains(body, "nu se conectează") || !strings.Contains(body, "APP_DEBUG pornit") || !strings.Contains(body, `name="sub" value="shop"`) {
		t.Error(body)
	}
	if body := l.op("setup", url.Values{"sub": {"../.."}}); !strings.Contains(body, "director invalid") {
		t.Error("path accepted")
	}
	l.op("setup", url.Values{"sub": {"shop"}, "newdb": {"1"}, "migrate": {"1"}})
	body = l.wait()
	s, _ := l.srv.Store.Site(1)
	if s.WebDir != "shop/public" || s.CMS != "laravel" || !strings.Contains(body, "Configurarea Laravel în app.ro: gata") {
		t.Fatalf("%q\n%s", s.WebDir, body)
	}
	e := l.envFile("app.ro/shop")
	if e.Get("APP_KEY") != "base64:old" || e.Get("APP_DEBUG") != "false" || e.DB().Name != "app_ro_app" {
		t.Errorf("%s", e)
	}
	copies, _ := filepath.Glob(filepath.Join(l.root, "app.ro/private_html/env-app.ro-*"))
	if len(copies) != 1 {
		t.Error("no copy of the old .env")
	} else if b, _ := os.ReadFile(copies[0]); string(b) != old {
		t.Error(string(b))
	}
	if !strings.Contains(l.ran(), "install --no-dev") || l.read("app.ro/public_html/app.ro/shop/public/.htaccess") == "" {
		t.Error("incomplete setup")
	}

	// The subdomain on its own, then back.
	l.op("setup", url.Values{"host": {"api.app.ro"}})
	l.wait()
	hosts, _ := l.srv.Store.SiteHosts(1)
	if hosts[0].WebDir != "public" || l.envFile("api.app.ro").DB().Name != "app_ro_app2" {
		t.Errorf("%+v", hosts[0])
	}
	l.op("schedule", url.Values{"host": {"api.app.ro"}, "on": {"1"}})
	l.op("off", url.Values{"host": {"api.app.ro"}})
	hosts, _ = l.srv.Store.SiteHosts(1)
	if js, _ := l.srv.Store.CronJobs(1); hosts[0].WebDir != "" || len(js) != 0 {
		t.Errorf("%+v %+v", hosts[0], js)
	}
	if s, _ := l.srv.Store.Site(1); s.WebDir != "shop/public" {
		t.Error("the other domain changed")
	}

	// A PHP version the project refuses.
	l.put("app.ro/public_html/api.app.ro/composer.json", `{"require":{"php":"^7.4","laravel/framework":"^8.0"}}`)
	l.op("setup", url.Values{"host": {"api.app.ro"}})
	if body := l.wait(); !strings.Contains(body, "cere PHP ^7.4") {
		t.Error("wrong PHP accepted")
	}
}

// A project that names a SQLite file which was not uploaded, and reads it as
// soon as it starts.
func TestLaravelSQLite(t *testing.T) {
	l := newLaravelEnv(t)
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	dir := "app.ro/public_html/app.ro"
	l.project(dir, "APP_KEY=base64:old\nAPP_URL=https://app.ro\nDB_CONNECTION=sqlite\nDB_DATABASE=C:\\\\work\\\\db.sqlite\n")
	l.put(dir+"/composer.json", `{"require":{"laravel/framework":"^12.0"},"scripts":{"post-autoload-dump":["@php artisan package:discover"]}}`)
	if _, body := l.get("/sites/1/laravel"); !strings.Contains(body, "fișierul lipsește") || !strings.Contains(body, `name="newdb" value="1" checked`) {
		t.Error(body)
	}
	l.reset("")
	l.op("setup", url.Values{})
	body := l.wait()
	if !strings.Contains(body, "Configurarea Laravel în app.ro: gata") || !strings.Contains(body, "am creat unul gol") {
		t.Error(body)
	}
	if v := l.envFile("app.ro").Get("DB_DATABASE"); v != filepath.Join(l.root, dir, "database/database.sqlite") {
		t.Error(v)
	}
	at := -1
	for _, x := range []string{"touch 'public_html/app.ro/database/database.sqlite'", "--no-scripts", "migrate --force", "optimize:clear", "run-script post-autoload-dump"} {
		i := strings.Index(l.ran(), x)
		if i <= at {
			t.Errorf("%q is missing or too early:\n%s", x, l.ran())
		}
		at = i
	}
	if l.dbNames(1) != "" {
		t.Error("made a MariaDB database too")
	}
	// The error shown is that of the migration: the cache may be a table that
	// is not there yet.
	for _, x := range strings.Split(l.ran(), "cd '") {
		if strings.Contains(x, "migrate --force") && strings.Contains(x, "optimize:clear") {
			t.Errorf("one script:\n%s", x)
		}
	}
	l.reset("migrate --force")
	l.op("setup", url.Values{"migrate": {"1"}})
	if body := l.wait(); !strings.Contains(body, "a eșuat: cod 1: boom") || strings.Contains(l.ran(), "optimize:clear") {
		t.Errorf("%s\n%s", body, l.ran())
	}

	// The application does not follow .env, whatever that says.
	file := filepath.Join(l.root, dir, "database/other.sqlite")
	for _, c := range []struct{ answer, want string }{
		{`{"env":true,"name":"sqlite","driver":"sqlite","db":"` + file + `"}`, "am creat unul gol, public_html/app.ro/database/other.sqlite"},
		{`{"env":true,"name":"sqlite","driver":"sqlite","db":"app_ro_app"}`, "a eșuat: .env cere MariaDB, dar aplicația folosește conexiunea"},
		{`{"env":false,"file":"/x/.env","name":"sqlite","driver":"sqlite","db":"` + file + `"}`, "aplicația nu poate citi /x/.env"},
	} {
		l.reset("")
		l.appDB = "hpanel-db:" + c.answer
		l.op("setup", url.Values{"newdb": {"1"}})
		if body := l.wait(); !strings.Contains(body, c.want) {
			t.Errorf("%s: %s", c.answer, body)
		}
		if made := strings.Contains(l.ran(), "touch 'public_html/app.ro/database/other.sqlite'"); made != strings.Contains(c.want, "am creat") || made && !strings.Contains(l.ran(), "migrate --force") {
			t.Errorf("%s:\n%s", c.answer, l.ran())
		}
	}

	// Its settings are in a file of its own.
	own := func(db string) string {
		return `hpanel-db:{"env":true,"file":"` + filepath.Join(l.root, dir, "runtime/apc.env") + `","name":"mysql","driver":"mysql","db":"` + db + `"}`
	}
	l.reset("")
	l.appDB = own("")
	l.op("setup", url.Values{"newdb": {"1"}, "migrate": {"1"}})
	if body := l.wait(); !strings.Contains(body, "l-am legat de .env") || !strings.Contains(l.ran(), "mkdir -p 'runtime' && ln -sfn '../.env' 'runtime/apc.env'") {
		t.Error(body, l.ran())
	}
	l.put(dir+"/runtime/apc.env", "APP_KEY=mine\nDB_CONNECTION=mysql\nDB_DATABASE=old\n")
	l.appDB = own("old")
	l.op("setup", url.Values{"newdb": {"1"}, "migrate": {"1"}})
	l.wait()
	if e := laravel.ParseEnv(l.read(dir + "/runtime/apc.env")); e.DB() != l.envFile("app.ro").DB() || e.DB().Name == "old" || e.Get("APP_KEY") != "mine" {
		t.Errorf("%s", e)
	}
	l.appDB = ""

	// A new database instead.
	l.op("setup", url.Values{"newdb": {"1"}, "migrate": {"1"}})
	l.wait()
	if d := l.envFile("app.ro").DB(); d.Driver != "mysql" || !strings.HasPrefix(d.Name, "app_ro_app") {
		t.Errorf("%+v", d)
	}
}

func TestLaravelOff(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	if _, body := e.get("/sites/1/laravel"); !strings.Contains(body, "Laravel nu e disponibil") {
		t.Error(body)
	}
	if _, body := e.post("/sites", url.Values{"domain": {"b.ro"}, "kind": {"laravel"}}); !strings.Contains(body, "MariaDB") {
		t.Error("created without MariaDB")
	}
}

func TestLaravelGit(t *testing.T) {
	gitsync.AllowFile = true
	defer func() { gitsync.AllowFile = false }()
	l := newLaravelEnv(t)
	l.srv.Sites.Git, l.srv.Sites.GitWork = &gitsync.Git{Home: t.TempDir()}, t.TempDir()
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"laravel"}})
	l.wait()
	env := l.envFile("app.ro").String()
	l.put("app.ro/public_html/app.ro/storage/app/user.jpg", "img")

	repo := t.TempDir()
	gitRun(t, repo, "init", "-q", "-b", "main")
	for n, c := range map[string]string{"artisan": "x", "composer.json": `{"require":{"laravel/framework":"^12.0"}}`, "public/index.php": "v2", "storage/app/.gitignore": "*"} {
		os.MkdirAll(filepath.Dir(filepath.Join(repo, n)), 0o755)
		os.WriteFile(filepath.Join(repo, n), []byte(c), 0o644)
	}
	gitRun(t, repo, "add", "-A", "-f")
	gitRun(t, repo, "commit", "-q", "-m", "1")
	l.post("/sites/1/git", url.Values{"url": {"file://" + repo}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/app.ro"}, "interval": {"0"}})
	l.reset("")
	if _, body := l.post("/sites/1/git/deploy", url.Values{}); !strings.Contains(body, "Deploy făcut") {
		t.Fatal(body)
	}
	if l.read("app.ro/public_html/app.ro/public/index.php") != "v2" || l.read("app.ro/public_html/app.ro/storage/app/user.jpg") != "img" ||
		l.envFile("app.ro").String() != env {
		t.Error("the deploy did not keep the application's data")
	}
	if r := l.ran(); !strings.Contains(r, "install --no-dev --optimize-autoloader --no-scripts") || !strings.Contains(r, "migrate --force") {
		t.Error(r)
	}
	l.op("git-migrate", url.Values{})
	l.reset("")
	l.post("/sites/1/git/deploy", url.Values{})
	if strings.Contains(l.ran(), "migrate") {
		t.Error("migrations ran although they are off")
	}

	// The SQLite database is not in the repository: it stays, also when the
	// deploy fails.
	dir := "app.ro/public_html/app.ro/"
	l.put(dir+".env", "DB_CONNECTION=sqlite\n")
	l.put(dir+"database/database.sqlite", "data")
	l.put(dir+"database/database.sqlite-wal", "wal")
	os.MkdirAll(filepath.Join(repo, "database/migrations"), 0o755)
	os.WriteFile(filepath.Join(repo, "database/migrations/1.php"), []byte("x"), 0o644)
	gitRun(t, repo, "add", "-A", "-f")
	gitRun(t, repo, "commit", "-q", "-m", "2")
	for _, fail := range []string{"", "--no-scripts"} {
		l.reset(fail)
		l.post("/sites/1/git/deploy", url.Values{})
		if l.read(dir+"database/database.sqlite") != "data" || l.read(dir+"database/database.sqlite-wal") != "wal" || l.read(dir+"database/migrations/1.php") != "x" {
			t.Errorf("the deploy (fail %q) lost the SQLite database", fail)
		}
	}
}
