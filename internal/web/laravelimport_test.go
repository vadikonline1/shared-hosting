package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/dbm"
	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/gitsync"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

const sqliteHead = "SQLite format 3\x00"

const importDBConfig = `<?php return ['default' => env('DB_CONNECTION', 'sqlite'), 'connections' => ['sqlite' => ['database' => env('DB_DATABASE', storage_path('app/data/voting.sqlite'))]]];`

// A domain that leaves Docker takes the data of its SQLite file to MariaDB.
func TestLaravelImportAfterDocker(t *testing.T) {
	l := newLaravelEnv(t)
	sites.DockerSettle = 0
	l.srv.Sites.GitWork = t.TempDir()
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	dir := "app.ro/public_html/app.ro"
	l.project(dir, "")
	l.put(dir+"/config/database.php", importDBConfig)
	l.put(dir+"/Dockerfile", "FROM php\nEXPOSE 80\n")
	if _, body := l.post("/sites/1/docker/0", url.Values{"kind": {"docker"}, "mount_path": {"/data"}}); !strings.Contains(body, "folosește acum Docker") {
		t.Fatal(body)
	}
	l.put(dir+"/storage/app/data/old.db", sqliteHead)
	l.put(dir+"/storage/app/data/voting.sqlite", sqliteHead)
	l.put(dir+"/storage/app/data/empty.sqlite", "")
	key := "base64:" + strings.Repeat("A", 43) + "="
	l.put(dir+"/storage/app/data/app.key", key+"\n")

	// Not while the containers write in it.
	file := "public_html/app.ro/storage/app/data/voting.sqlite"
	l.op("setup", url.Values{"import": {file}})
	if body := l.wait(); !strings.Contains(body, "rulează în Docker") || l.dbNames(1) != "" {
		t.Fatal(body)
	}

	// A failure leaves no database and no .env.
	l.reset("copy.php\" copy")
	if _, body := l.post("/sites/1/docker/0", url.Values{"kind": {"website"}}); !strings.Contains(body, "trec acum în MariaDB") {
		t.Fatal(body)
	}
	if body := l.wait(); !strings.Contains(body, "a eșuat: mutarea datelor") || l.dbNames(1) != "" {
		t.Fatal(body)
	}
	if _, err := os.Stat(filepath.Join(l.root, dir, ".env")); err == nil {
		t.Fatal(".env stays without its database")
	}
	if len(l.apps.once) != 1 || l.apps.once[0].Entrypoint[0] != "chmod" || !strings.HasSuffix(l.apps.once[0].Binds[0], "/app.ro/data/app.ro:/hpanel/0") {
		t.Fatalf("%+v", l.apps.once)
	}
	if s, _ := l.srv.Store.Site(1); s.WebDir != "public" {
		t.Fatal("the database is public")
	}

	// Again, from the Laravel page.
	_, body := l.get("/sites/1/laravel")
	if a, b := strings.Index(body, "voting.sqlite</option>"), strings.Index(body, "old.db</option>"); a < 0 || b < a || strings.Contains(body, "empty.sqlite") {
		t.Fatal(body)
	}
	l.reset("")
	l.op("setup", url.Values{"import": {"public_html/app.ro/.env.example"}})
	if body := l.wait(); !strings.Contains(body, "nu mai găsesc baza SQLite") {
		t.Fatal(body)
	}
	l.reset("")
	l.op("setup", url.Values{"import": {file}})
	if body := l.wait(); !strings.Contains(body, "Configurarea Laravel în app.ro: gata") || !strings.Contains(body, "voting.sqlite: 7 rânduri în 2 tabele") {
		t.Fatal(body)
	}
	if e := l.envFile("app.ro"); !e.DB().MySQL() || e.Get("APP_KEY") != key {
		t.Fatal(e)
	}
	at := -1
	for _, x := range []string{`copy.php" check`, `DB_CONNECTION=sqlite DB_DATABASE="$t/db.sqlite"`, "\nphp artisan migrate --force", `copy.php" copy`} {
		i := strings.Index(l.ran()[at+1:], x)
		if i < 0 {
			t.Fatalf("%q is missing or too early:\n%s", x, l.ran())
		}
		at += 1 + i
	}
	if b, _ := filepath.Glob(filepath.Join(l.root, "app.ro/tmp/import-*")); len(b) != 0 {
		t.Fatal("the copy was left behind")
	}

	// Configured: another round through Docker keeps its database.
	l.post("/sites/1/docker/0", url.Values{"kind": {"docker"}})
	if _, body := l.post("/sites/1/docker/0", url.Values{"kind": {"website"}}); !strings.Contains(body, "datele lor au rămas") {
		t.Fatal(body)
	}
}

// A project that nobody configured keeps its data in a deploy, and gets the
// packages that its repository does not have.
func TestGitUnconfiguredLaravel(t *testing.T) {
	gitsync.AllowFile = true
	defer func() { gitsync.AllowFile = false }()
	l := newLaravelEnv(t)
	repo := t.TempDir()
	gitRun(t, repo, "init", "-q", "-b", "main")
	for n, c := range map[string]string{"artisan": "x", "composer.json": `{"require":{"laravel/framework":"^12.0"}}`, "public/index.php": "nou", "storage/app/.gitignore": "*"} {
		put(t, filepath.Join(repo, n), c)
	}
	gitRun(t, repo, "add", "-A", "-f")
	gitRun(t, repo, "commit", "-q", "-m", "1")
	l.srv.Sites.Git = &gitsync.Git{Home: t.TempDir()}
	l.srv.Sites.GitWork = t.TempDir()
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	dir := "app.ro/public_html/app.ro"
	l.project(dir, "APP_KEY=x\n")
	l.put(dir+"/config/database.php", importDBConfig)
	l.put(dir+"/storage/app/data/voting.sqlite", sqliteHead)
	l.post("/sites/1/git", url.Values{"url": {"file://" + repo}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/app.ro"}, "interval": {"0"}})
	l.reset("composer.phar")
	if _, body := l.post("/sites/1/git/deploy", url.Values{}); !strings.Contains(body, "pachetele PHP (vendor) nu s-au putut instala") {
		t.Fatal(body)
	}
	l.reset("")
	l.post("/sites/1/git/deploy", url.Values{})
	if l.read(dir+"/public/index.php") != "nou" || l.read(dir+"/storage/app/data/voting.sqlite") != sqliteHead || l.read(dir+"/.env") != "APP_KEY=x\n" {
		t.Fatal("data lost")
	}
	if !strings.Contains(l.ran(), "composer.phar\" install") || strings.Contains(l.ran(), "migrate") {
		t.Fatal(l.ran())
	}
}

// With a real project (with vendor/), MariaDB, PHP and Docker, as root:
// HPANEL_TEST_LARAVEL=/dir HPANEL_TEST_MARIADB_DSN="root:x@tcp(127.0.0.1:3306)/"
func TestLaravelImportReal(t *testing.T) {
	src, dsn := os.Getenv("HPANEL_TEST_LARAVEL"), os.Getenv("HPANEL_TEST_MARIADB_DSN")
	if src == "" || dsn == "" {
		t.Skip("HPANEL_TEST_LARAVEL and HPANEL_TEST_MARIADB_DSN are not set")
	}
	run := func(script string) string {
		t.Helper()
		out, err := exec.Command("bash", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%s\n%v\n%s", script, err, out)
		}
		return string(out)
	}
	l := newLaravelEnv(t)
	m := l.srv.Sites
	db, err := dbm.Open(dsn, "%")
	if err != nil {
		t.Fatal(err)
	}
	m.DB = db
	defer func() {
		dbs, _ := l.srv.Store.Databases(1)
		for _, d := range dbs {
			db.Drop(context.Background(), d.Name, d.User)
		}
	}()
	m.SiteDB = func(name, user, pass string) (*sql.DB, error) { return dbm.OpenAs(dsn, name, user, pass) }
	m.PHPDBHost = dsn[strings.Index(dsn, "(")+1 : strings.Index(dsn, ")")]
	m.Apps = docker.New("/var/run/docker.sock")
	m.Compose = &docker.Compose{Bin: "docker", Host: "unix:///var/run/docker.sock"}
	m.GitWork = t.TempDir()
	m.PortMin, m.PortMax = 28500, 28510
	sites.DockerSettle = 3 * time.Second
	const uid = 1000 // the site's user
	home := filepath.Join(l.root, "app.ro")
	for p := home; p != "/tmp" && p != "/"; p = filepath.Dir(p) {
		os.Chmod(p, 0o755)
	}
	m.RunSite = func(ctx context.Context, s *store.Site, script string, out io.Writer) error {
		// What the ACLs of a real server do, except in the containers' files.
		exec.Command("bash", "-c", "find "+home+" -user 0 ! -type l -exec chmod a+rwX {} +").Run()
		c := exec.CommandContext(ctx, "bash", "-c", "cd; "+script)
		c.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		c.Stdout, c.Stderr = out, out
		return c.Run()
	}
	l.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"php"}})
	dir := filepath.Join(home, "public_html/app.ro")
	run("rm -rf " + dir + " && cp -r " + src + " " + dir)
	put(t, filepath.Join(dir, "Dockerfile"), "FROM php:8.4-cli-alpine\nCOPY . /app\nRUN chown -R www-data /app/storage /app/bootstrap\nWORKDIR /app\nUSER www-data\nEXPOSE 8002\nENTRYPOINT [\"sh\",\"/app/start.sh\"]\n")
	put(t, filepath.Join(dir, "start.sh"), "set -e\numask 077\nexport APP_KEY=\"$(cat storage/app/data/app.key 2>/dev/null)\"\nif [ -z \"$APP_KEY\" ]; then APP_KEY=\"base64:$(head -c32 /dev/urandom | base64)\"; echo \"$APP_KEY\" > storage/app/data/app.key; fi\ntouch storage/app/data/voting.sqlite\nphp artisan migrate --force && php artisan app:bootstrap && php seed.php && touch storage/app/data/seeded && exec php artisan serve --host=0.0.0.0 --port=8002\n")
	os.Remove(filepath.Join(dir, ".dockerignore")) // the image takes vendor/ too
	put(t, filepath.Join(dir, "compose.yaml"), "services:\n  app:\n    build: .\n    ports: ['8002']\n    cap_drop: [ALL]\n    volumes: ['./storage:/app/storage']\n  cron:\n    build: .\n    entrypoint: [php, artisan, 'schedule:work']\n    volumes: ['./storage:/app/storage']\n")
	put(t, filepath.Join(dir, "seed.php"), os.Getenv("HPANEL_TEST_SEED"))
	defer func() {
		exec.Command("bash", "-c", "docker ps -aq --filter name=hpapp-app-ro | xargs -r docker rm -f").Run()
	}()
	if _, body := l.post("/sites/1/docker/0", url.Values{"kind": {"docker"}, "service": {"app"}}); !strings.Contains(body, "folosește acum Docker") {
		t.Fatal(body)
	}
	lite := filepath.Join(dir, "storage/app/data/voting.sqlite")
	for range 40 {
		if _, err := os.Stat(filepath.Join(dir, "storage/app/data/seeded")); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Log(run("ls -ln " + filepath.Dir(lite)))
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	m.WebAddr = ln.Addr().String()
	ln.Close()
	if _, body := l.post("/sites/1/docker/0", url.Values{"kind": {"website"}}); !strings.Contains(body, "trec acum în MariaDB") {
		t.Fatal(body)
	}
	before := run("sha256sum < " + lite)
	web := exec.Command("php", "-S", m.WebAddr, "-t", filepath.Join(dir, "public"))
	web.Env = []string{"PATH=/usr/bin:/bin"}
	web.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid}} // the group reads private_html
	web.Start()
	defer web.Process.Kill()
	body := l.wait()
	t.Log(fmt.Sprint(m.LaravelRun(must(l.srv.Store.Site(1)))))
	if !strings.Contains(body, "Date mutate din") || !strings.Contains(body, "Prima pagină: ") || !strings.Contains(body, "am pornit sarcinile programate") {
		t.Fatal(body)
	}
	if run("sha256sum < "+lite) != before {
		t.Fatal("the old file changed")
	}
	e := l.envFile("app.ro")
	if e.Get("APP_KEY") != strings.TrimSpace(l.read("app.ro/public_html/app.ro/storage/app/data/app.key")) {
		t.Fatal("another key")
	}
	conn, _ := json.Marshal([]string{e.Get("DB_HOST"), e.Get("DB_PORT"), e.DB().Name, e.DB().User, e.DB().Password})
	t.Setenv("DB", string(conn))
	same := run(`cd ` + dir + ` && php -r '
$c = json_decode(getenv("DB"), true);
$l = new PDO("sqlite:storage/app/data/voting.sqlite"); $d = new PDO("mysql:host=$c[0];port=$c[1];dbname=$c[2];charset=utf8mb4", $c[3], $c[4]);
foreach ($l->query("SELECT name FROM sqlite_master WHERE type=\"table\" AND name NOT LIKE \"sqlite_%\" AND name<>\"migrations\"")->fetchAll(PDO::FETCH_COLUMN) as $t) {
  $a = $l->query("SELECT * FROM \"$t\" ORDER BY 1,2")->fetchAll(PDO::FETCH_ASSOC); $k = $a ? "` + "`" + `".implode("` + "`,`" + `", array_keys($a[0]))."` + "`" + `" : "*";
  $b = $d->query("SELECT $k FROM ` + "`$t`" + ` ORDER BY 1,2")->fetchAll(PDO::FETCH_ASSOC);
  echo $t, " ", count($a), " ", $a == $b ? "same" : "DIFFERENT ".substr(json_encode([array_diff_assoc($a[0],$b[0]),array_diff_assoc($b[0],$a[0])], JSON_PARTIAL_OUTPUT_ON_ERROR), 0, 400), "\n";
}'`)
	t.Log(same)
	if strings.Contains(same, "DIFFERENT") {
		t.Fatal("not the same data")
	}
}

func must[T any](v T, _ error) T { return v }
