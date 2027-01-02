package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/gitsync"
	"github.com/vadikonline1/shared-hosting/internal/sites"
)

func put(t *testing.T, p, text string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o775)
	if err := os.WriteFile(p, []byte(text), 0o664); err != nil {
		t.Fatal(err)
	}
}

func dockerEnv(t *testing.T) (e *env, pub string, vhost func(string) string, log func() string) {
	sites.DockerSettle = 0
	e = newEnv(t)
	d := t.TempDir()
	put(t, filepath.Join(d, "docker"), "#!/bin/sh\necho \"$@\" >> "+d+"/log\nexit 0\n")
	os.Chmod(filepath.Join(d, "docker"), 0o755)
	e.srv.Sites.Compose = &docker.Compose{Bin: filepath.Join(d, "docker"), Host: "unix:///x.sock"}
	e.srv.Sites.GitWork = t.TempDir()
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	return e, filepath.Join(e.root, "shop.ro", "public_html", "shop.ro"),
		func(n string) string {
			b, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", n+".conf"))
			return string(b)
		},
		func() string { b, _ := os.ReadFile(filepath.Join(d, "log")); return string(b) }
}

func TestDomainDockerModes(t *testing.T) {
	e, pub, vhost, _ := dockerEnv(t)
	key := "hpapp-shop-ro-h0"
	if _, body := e.get("/sites/1"); strings.Contains(body, "Am găsit un proiect Docker") || strings.Contains(body, "#docker") || strings.Contains(body, `id="docker"`) {
		t.Fatal("Docker offered without a Docker file")
	}
	// Also one folder deeper, filled in by itself.
	put(t, filepath.Join(pub, "backend", "docker-compose.yml"), "services: {web: {image: nginx}}\n")
	if _, body := e.get("/sites/1"); !strings.Contains(body, "<code>backend/docker-compose.yml</code>") || !strings.Contains(body, `name="dir" value="backend"`) {
		t.Fatal("backend not found")
	}
	if _, body := e.get("/sites/1/logs"); !strings.Contains(body, "/sites/1#docker") {
		t.Fatal("no menu item on the other pages")
	}
	os.RemoveAll(filepath.Join(pub, "backend"))
	if _, body := e.get("/sites/1/logs"); strings.Contains(body, "#docker") {
		t.Fatal("menu item without a Docker file")
	}
	put(t, filepath.Join(pub, "Dockerfile"), "FROM nginx:alpine\nEXPOSE 8081\n")
	put(t, filepath.Join(pub, ".env"), "SECRET=1")
	e.srv.Sites.SweepSecretsLogged(1)
	if fi, _ := os.Lstat(filepath.Join(pub, ".env")); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("not moved")
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "Am găsit un proiect Docker") {
		t.Fatal("no suggestion")
	}

	// A container that stops leaves the website.
	e.apps.dead = false
	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"docker"}, "dir": {"nope"}}); !strings.Contains(body, "nu există") {
		t.Fatal("missing dir accepted")
	}
	if strings.Contains(vhost("site_shop_ro"), "app_shop_ro") || !strings.Contains(vhost("site_shop_ro"), "lsphp") {
		t.Fatal("website gone before Docker works")
	}

	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"docker"}, "env": {"A=1"}, "mount_path": {"/data"}}); !strings.Contains(body, "Domeniul folosește acum Docker") {
		t.Fatal("not started")
	}
	sp := e.apps.specs[key]
	if sp.ContainerPort != 8081 || !e.apps.running[key] || sp.Env[0] != "A=1" || !strings.HasSuffix(sp.Binds[0], "/shop.ro/data/shop.ro:/data") {
		t.Fatalf("%+v", sp)
	}
	// Its .env is a file again, in the second build too.
	if names := e.apps.built[key+":git"]; !strings.Contains(strings.Join(names, ","), ".env") {
		t.Fatal(names)
	}
	e.srv.Sites.SweepSecretsLogged(1)
	if fi, _ := os.Lstat(filepath.Join(pub, ".env")); !fi.Mode().IsRegular() {
		t.Fatal("moved although it is not served")
	}
	v := vhost("site_shop_ro")
	if !strings.Contains(v, "address                 127.0.0.1:20000") || strings.Contains(v, "lsphp") || !strings.Contains(v, "autoLoadHtaccess        0") {
		t.Fatal(v)
	}
	if _, body := e.get("/sites/1"); strings.Contains(body, "Am găsit un proiect Docker") {
		t.Fatal("still suggested")
	}
	if _, body := e.post("/sites/1/hosts/0/empty", url.Values{"confirm": {"shop.ro"}}); !strings.Contains(body, "rulează un proiect Docker") {
		t.Fatal("emptied under a container")
	}

	// Stopping the domain stops the container.
	e.post("/sites/1/suspend", url.Values{"on": {"1"}})
	if e.apps.running[key] {
		t.Fatal("still runs")
	}
	e.post("/sites/1/suspend", url.Values{"on": {"0"}})
	if !e.apps.running[key] {
		t.Fatal("not started again")
	}

	// Both: the website, with the containers under one path.
	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"both"}, "path": {"api"}}); !strings.Contains(body, "website și Docker") {
		t.Fatal("both")
	}
	v = vhost("site_shop_ro")
	if !strings.Contains(v, "context /api/ {") || !strings.Contains(v, "websocket /api/ {") || !strings.Contains(v, "lsphp") || !strings.Contains(v, "Dockerfile") {
		t.Fatal(v)
	}
	if fi, _ := os.Lstat(filepath.Join(pub, ".env")); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal(".env is public")
	}
	for _, bad := range []string{"", "/", "/a b/", "/../x/", "/.well-known/"} {
		if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"both"}, "path": {bad}}); !strings.Contains(body, "adres") || strings.Contains(body, "Domeniul are acum") {
			t.Fatalf("path %q accepted", bad)
		}
	}

	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"website"}}); !strings.Contains(body, "doar website") {
		t.Fatal("website")
	}
	if v = vhost("site_shop_ro"); strings.Contains(v, "/api/") || len(e.apps.specs) != 0 {
		t.Fatal(v, e.apps.specs)
	}
	if _, body := e.get("/sites/1"); strings.Contains(body, "Am găsit un proiect Docker") {
		t.Fatal("asked again")
	}
}

func TestDomainDockerFailedStart(t *testing.T) {
	e, pub, vhost, _ := dockerEnv(t)
	put(t, filepath.Join(pub, "Dockerfile"), "FROM x\n")
	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"docker"}}); !strings.Contains(body, "EXPOSE") || !strings.Contains(body, "vizitatorii văd în continuare website-ul") {
		t.Fatal("no error shown")
	}
	if !strings.Contains(vhost("site_shop_ro"), "lsphp") {
		t.Fatal("website gone")
	}
	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"docker"}, "port": {"80"}}); !strings.Contains(body, "Domeniul folosește acum Docker") {
		t.Fatal("port")
	}
	if code, _ := e.post("/sites/1/docker/7", url.Values{"kind": {"docker"}}); code == 500 {
		t.Fatal(code)
	}
}

// A project deployed from Git into a subdomain, with data kept beside it.
func TestDomainDockerGit(t *testing.T) {
	gitsync.AllowFile = true
	defer func() { gitsync.AllowFile = false }()
	e, _, vhost, log := dockerEnv(t)
	e.srv.Sites.Git = &gitsync.Git{Home: t.TempDir()}
	e.post("/sites/1/hosts", url.Values{"host": {"app.shop.ro"}})
	pub := filepath.Join(e.root, "shop.ro", "public_html", "app.shop.ro")
	repo := t.TempDir()
	put(t, filepath.Join(repo, "index.html"), "v1")
	put(t, filepath.Join(repo, "backend", "compose.yaml"), `services:
  web:
    build: .
    ports: ["8080:80"]
    volumes: ["./data:/data", "./up:/up", "./web.conf:/c", "db:/db"]
volumes: {db: {name: shared}}
`)
	put(t, filepath.Join(repo, "backend", "web.conf"), "c1")
	put(t, filepath.Join(repo, "backend", "up", ".gitkeep"), "")
	put(t, filepath.Join(repo, "backend", "old.js"), "x")
	gitRun(t, repo, "init", "-q", "-b", "main")
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "1")
	e.post("/sites/1/git", url.Values{"url": {"file://" + repo}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/app.shop.ro"}, "keep": {""}, "interval": {"0"}})
	if _, body := e.post("/sites/1/git/deploy", url.Values{}); !strings.Contains(body, "Deploy făcut") {
		t.Fatal(body)
	}
	if _, body := e.post("/sites/1/docker/1", url.Values{"kind": {"both"}, "path": {"/api/"}, "dir": {"backend"}}); !strings.Contains(body, "website și Docker") {
		t.Fatal("both")
	}
	v := vhost("site_shop_ro-h1")
	if !strings.Contains(v, "context /api/ {") || !strings.Contains(v, "^/+backend(/|$)") {
		t.Fatal(v)
	}
	if l := log(); !strings.Contains(l, "--project-name hpapp-shop-ro-h1") || !strings.Contains(l, "up --no-start --force-recreate") {
		t.Fatal(l)
	}
	ov, _ := os.ReadFile(filepath.Join(e.srv.Sites.GitWork, "hpapp-shop-ro-h1.override.yml"))
	if !strings.Contains(string(ov), `name: "hpapp-shop-ro-h1_db"`) || !strings.Contains(string(ov), ":80\"") {
		t.Fatal(string(ov))
	}

	put(t, filepath.Join(pub, "backend", "data", "x.db"), "live")
	put(t, filepath.Join(pub, "backend", "up", "a.jpg"), "img")
	put(t, filepath.Join(repo, "backend", "web.conf"), "c2")
	os.Remove(filepath.Join(repo, "backend", "old.js"))
	put(t, filepath.Join(repo, "index.html"), "v2")
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "2")
	before := strings.Count(log(), " up -d")
	if _, body := e.post("/sites/1/git/deploy", url.Values{}); !strings.Contains(body, "Deploy făcut") {
		t.Fatal(body)
	}
	if strings.Count(log(), " up -d") != before+1 {
		t.Fatal("not built again")
	}
	for f, want := range map[string]string{"backend/data/x.db": "live", "backend/up/a.jpg": "img", "backend/web.conf": "c2", "index.html": "v2", "backend/old.js": ""} {
		if b, _ := os.ReadFile(filepath.Join(pub, f)); string(b) != want {
			t.Errorf("%s = %q", f, b)
		}
	}

	e.post("/sites/1/git", url.Values{"url": {"https://x.ro/r.git"}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/shop.ro"}, "interval": {"0"}})
	e.post("/sites/1/hosts/1/delete", url.Values{"files": {"1"}})
	if !strings.Contains(log(), "down --remove-orphans --volumes") {
		t.Fatal(log())
	}
	if rows, _ := e.srv.Store.DomainDockers(0); len(rows) != 0 {
		t.Fatal(rows)
	}
}

// The data folder becomes the containers': at once while it is empty, and with
// the files that are in it when the program stops for lack of rights.
func TestDomainDockerOwner(t *testing.T) {
	e, pub, _, _ := dockerEnv(t)
	put(t, filepath.Join(pub, "Dockerfile"), "FROM x\nEXPOSE 80\n")
	data := filepath.Join(e.root, "shop.ro", "data", "shop.ro")
	form := url.Values{"kind": {"docker"}, "mount_path": {"/app/data"}}
	started := func() {
		t.Helper()
		if _, body := e.post("/sites/1/docker/0", form); !strings.Contains(body, "Domeniul folosește acum Docker") {
			t.Fatal(body)
		}
	}
	os.MkdirAll(data, 0o775) // as older versions made it
	started()
	if n := len(e.apps.owned); n == 0 || e.apps.owned[0][data] == "" {
		t.Fatal("empty folder not handed over", e.apps.owned)
	}
	put(t, filepath.Join(data, "app.db"), "live")
	n := len(e.apps.owned)
	started()
	if len(e.apps.owned) != n {
		t.Fatal("touched data of a program that works")
	}
	e.apps.noOwner, e.apps.logs = true, "chown: cannot read directory '/app/data': Permission denied"
	started()
	if b, _ := os.ReadFile(filepath.Join(data, "app.db")); string(b) != "live" || len(e.apps.owned) != n+1 {
		t.Fatalf("%q %v", b, e.apps.owned)
	}
	if l, _ := filepath.Glob(filepath.Join(filepath.Dir(data), ".docker-*")); len(l) != 0 {
		t.Fatal(l)
	}
	// Another reason to stop leaves the files alone.
	e.apps.noOwner, e.apps.logs = true, "lipsește DB_HOST"
	if _, body := e.post("/sites/1/docker/0", form); !strings.Contains(body, "DB_HOST") || len(e.apps.owned) != n+1 {
		t.Fatal("handed over")
	}
}

// The rootless Docker of some servers can't limit the processor and refuses
// the container: the project starts without the limit, and the page says so.
func TestDomainDockerNoCPULimit(t *testing.T) {
	e, pub, _, _ := dockerEnv(t)
	put(t, filepath.Join(pub, "compose.yaml"), "services: {web: {image: nginx, cpus: 1.5, ports: [\"80:80\"]}}\n")
	override := func() string {
		b, _ := filepath.Glob(filepath.Join(e.srv.Sites.GitWork, "*.yml"))
		var all string
		for _, f := range b {
			s, _ := os.ReadFile(f)
			all += string(s)
		}
		return all
	}
	const note = "Limita de procesor"
	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"docker"}}); strings.Contains(body, note) || strings.Contains(override(), "cpus") {
		t.Fatal("limit dropped although Docker can apply it", override())
	}
	e.apps.noCPU = true
	if _, body := e.post("/sites/1/docker/0", url.Values{"kind": {"docker"}}); !strings.Contains(body, note) || !strings.Contains(override(), "cpus: !reset null") {
		t.Fatal("limit kept", override())
	}
}
