package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gitsync"
)

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "HOME="+dir)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", args, out)
	}
}

func TestGitDeploy(t *testing.T) {
	gitsync.AllowFile = true
	defer func() { gitsync.AllowFile = false }()
	repo := t.TempDir()
	gitRun(t, repo, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(repo, "index.php"), []byte("v1"), 0o644)
	os.MkdirAll(filepath.Join(repo, "uploads"), 0o755)
	os.WriteFile(filepath.Join(repo, "uploads", "from-git"), []byte("x"), 0o644)
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "1")

	e := newEnv(t)
	e.srv.Sites.Git = &gitsync.Git{Home: t.TempDir()}
	e.srv.Sites.GitWork = t.TempDir()
	e.login()
	e.post("/sites", url.Values{"domain": {"blog.ro"}, "kind": {"php"}})
	pub := filepath.Join(e.root, "blog.ro", "public_html", "blog.ro")
	os.MkdirAll(filepath.Join(pub, "uploads"), 0o755)
	os.WriteFile(filepath.Join(pub, "uploads", "user.jpg"), []byte("img"), 0o644)
	os.WriteFile(filepath.Join(pub, ".env"), []byte("SECRET=1"), 0o644)

	// The webhook address and token show before anything is saved, but do
	// nothing yet.
	hookRe := regexp.MustCompile(`/hooks/git/1/([A-Za-z0-9_-]+)`)
	_, fresh := e.get("/sites/1")
	early := hookRe.FindStringSubmatch(fresh)
	if early == nil || !strings.Contains(fresh, `<code class="wrap">`+early[1]+`</code>`) {
		t.Fatal("webhook not shown before setup")
	}
	if code := (&http2{e}).post(early[0]); code != 404 {
		t.Fatalf("hook without git settings: %d", code)
	}

	if _, body := e.post("/sites/1/git", url.Values{"url": {"http://x.ro/r.git"}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/blog.ro"}, "interval": {"0"}}); !strings.Contains(body, "https://") {
		t.Fatal("http url accepted")
	}
	if _, body := e.post("/sites/1/git", url.Values{"url": {"file://" + repo}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/blog.ro"},
		"keep": {".env uploads"}, "interval": {"15"}, "token": {"tok-123"}}); !strings.Contains(body, "Setările Git au fost salvate") {
		t.Fatal(body)
	}
	_, body := e.post("/sites/1/git/deploy", url.Values{})
	if !strings.Contains(body, "Deploy făcut") {
		t.Fatalf("deploy: %s", body)
	}
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(pub, p)); return string(b) }
	if read("index.php") != "v1" || read("uploads/user.jpg") != "img" || read(".env") != "SECRET=1" || read("index.html") != "" {
		t.Fatal("deploy result wrong")
	}
	if _, err := os.Stat(filepath.Join(pub, "uploads", "from-git")); err == nil {
		t.Fatal("kept dir was replaced")
	}
	if m, _ := filepath.Glob(filepath.Join(e.root, "blog.ro", "backup", "git", "blog.ro-*.tar.gz")); len(m) != 1 {
		t.Fatal("no pre-deploy backup")
	}
	_, page := e.get("/sites/1")
	if strings.Contains(page, "tok-123") || !strings.Contains(page, "salvat; gol = neschimbat") {
		t.Fatal("token shown or not saved")
	}
	hook := hookRe.FindString(page)
	if hook != early[0] {
		t.Fatalf("webhook url changed on save: %q, was %q", hook, early[0])
	}
	// Save without token keeps it.
	e.post("/sites/1/git", url.Values{"url": {"file://" + repo}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/blog.ro"}, "keep": {".env uploads"}, "interval": {"15"}})
	if g, _ := e.srv.Store.SiteGit(1); g.Token != "tok-123" {
		t.Fatal("token lost")
	}

	// New commit, deployed by the webhook (no login needed; wrong secret 404).
	os.WriteFile(filepath.Join(repo, "index.php"), []byte("v2"), 0o644)
	gitRun(t, repo, "commit", "-q", "-am", "2")
	anon := &http2{e}
	if code := anon.post("/hooks/git/1/wrong"); code != 404 {
		t.Fatalf("bad secret: %d", code)
	}
	if code := anon.post(hook); code != 202 {
		t.Fatalf("hook: %d", code)
	}
	for i := 0; i < 50 && read("index.php") != "v2"; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if read("index.php") != "v2" {
		t.Fatal("webhook did not deploy")
	}
}

// A deploy leaves moved secrets in place, even without a "keep" entry, and
// moves the ones that come with the repository.
func TestGitDeploySecrets(t *testing.T) {
	gitsync.AllowFile = true
	defer func() { gitsync.AllowFile = false }()
	e := newEnv(t)
	e.login()
	e.srv.Sites.Git = &gitsync.Git{Home: t.TempDir()}
	e.srv.Sites.GitWork = t.TempDir()
	e.post("/sites", url.Values{"domain": {"blog.ro"}, "kind": {"php"}})
	pub := filepath.Join(e.root, "blog.ro", "public_html", "blog.ro")
	e.post("/sites/1/files/save", url.Values{"path": {"public_html/blog.ro/.env"}, "content": {"LIVE=1"}})
	repo := t.TempDir()
	os.WriteFile(filepath.Join(repo, "index.php"), []byte("v1"), 0o644)
	os.WriteFile(filepath.Join(repo, "prod.env"), []byte("REPO=1"), 0o644)
	gitRun(t, repo, "init", "-q", "-b", "main")
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "1")
	e.post("/sites/1/git", url.Values{"url": {"file://" + repo}, "mode": {"branch"}, "branch": {"main"}, "target": {"public_html/blog.ro"}, "keep": {""}, "interval": {"0"}})
	for i := 0; i < 2; i++ {
		if _, err := e.srv.Sites.DeployGit(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]string{".env": "LIVE=1", "prod.env": "REPO=1"} {
			b, _ := os.ReadFile(filepath.Join(pub, name))
			fi, err := os.Lstat(filepath.Join(pub, name))
			if err != nil || fi.Mode()&os.ModeSymlink == 0 || string(b) != want {
				t.Fatalf("deploy %d: %s: %q %v", i, name, b, err)
			}
		}
	}
}

// A release with several archives: the site follows the chosen one.
func TestGitDeployReleaseArchive(t *testing.T) {
	pack := func(text string) []byte {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		f, _ := z.Create("app-1/index.php") // one directory around everything
		f.Write([]byte(text))
		f, _ = z.Create("app-1/vendor/autoload.php")
		f.Write([]byte("<?php"))
		z.Close()
		return b.Bytes()
	}
	version := 9
	var hub *httptest.Server
	hub = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/repos/o/app/releases":
			type m = map[string]any
			var list []m
			for v := version; v > 7; v-- {
				var as []m
				for i, k := range []string{"docker", "shared"} {
					n := fmt.Sprintf("app-%s-v1.%d.0.zip", k, v)
					as = append(as, m{"id": v*10 + i, "name": n, "browser_download_url": hub.URL + "/dl/" + n})
				}
				list = append(list, m{"tag_name": fmt.Sprintf("v1.%d.0", v), "assets": as})
			}
			json.NewEncoder(w).Encode(list)
		case strings.HasPrefix(r.URL.Path, "/dl/"):
			w.Write(pack(strings.TrimPrefix(r.URL.Path, "/dl/")))
		default:
			w.WriteHeader(404)
		}
	}))
	defer hub.Close()

	e := newEnv(t)
	e.login()
	e.srv.Sites.Git = &gitsync.Git{Bin: "/bin/false", Home: t.TempDir(), HTTP: hub.Client().Transport}
	e.srv.Sites.GitWork = t.TempDir()
	e.post("/sites", url.Values{"domain": {"blog.ro"}, "kind": {"php"}})
	if _, body := e.post("/sites/1/git/variants", url.Values{"url": {hub.URL + "/o/app.git"}}); !strings.Contains(body, `"name":"app-shared","from":"app-shared-v1.9.0.zip"`) {
		t.Fatal(body)
	}
	form := url.Values{"url": {hub.URL + "/o/app.git"}, "mode": {"release"}, "variant": {"app-shared"}, "target": {"public_html/blog.ro"}, "interval": {"15"}}
	e.post("/sites/1/git", form)
	if _, page := e.get("/sites/1"); !strings.Contains(page, `<option value="app-shared" selected>`) {
		t.Fatal("variant not shown")
	}
	index := filepath.Join(e.root, "blog.ro", "public_html", "blog.ro", "index.php")
	for version = 9; version < 12; version += 2 { // v1.11.0 is newer than v1.9.0
		want := fmt.Sprintf("app-shared-v1.%d.0.zip", version)
		_, body := e.post("/sites/1/git/deploy", url.Values{})
		if b, _ := os.ReadFile(index); string(b) != want || !strings.Contains(body, want) {
			t.Fatalf("deployed %q, want %s", b, want)
		}
	}
	// The form shows the saved directory, not the first one.
	e.post("/sites/1/hosts", url.Values{"host": {"app.blog.ro"}})
	if site, _ := e.srv.Store.Site(1); len(e.srv.Sites.GitTargets(site)) < 2 {
		t.Fatal("no second directory to test with")
	} else {
		last := e.srv.Sites.GitTargets(site)[len(e.srv.Sites.GitTargets(site))-1]
		form.Set("target", last)
		e.post("/sites/1/git", form)
		if _, page := e.get("/sites/1"); !strings.Contains(page, "<option selected>"+last+"</option>") {
			t.Fatal("saved directory not selected: " + last)
		}
	}
	form.Set("variant", "a|b")
	if _, body := e.post("/sites/1/git", form); !strings.Contains(body, "invalidă") {
		t.Fatal("bad variant accepted")
	}
}

// http2 posts without the session cookie (like GitHub calling the hook).
type http2 struct{ e *env }

func (h *http2) post(p string) int {
	resp, err := http.Post(h.e.url+p, "application/json", strings.NewReader(`{"ref":"x"}`))
	if err != nil {
		h.e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
