package web

import (
	"net/http"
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
