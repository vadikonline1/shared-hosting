package gitsync

import (
	"archive/tar"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sh(t *testing.T, dir string, args ...string) {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", args, out)
	}
}

// NewTestRepo makes a repository with branches main and dev and tags.
func newRepo(t *testing.T) string {
	d := t.TempDir()
	sh(t, d, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(d, "index.php"), []byte("main"), 0o644)
	os.Symlink("/etc/passwd", filepath.Join(d, "evil"))
	sh(t, d, "add", "-A")
	sh(t, d, "commit", "-q", "-m", "1")
	sh(t, d, "tag", "v1.2.0")
	sh(t, d, "tag", "v1.10.0")
	sh(t, d, "tag", "v2.0.0-rc1")
	sh(t, d, "tag", "notaversion")
	sh(t, d, "checkout", "-q", "-b", "dev")
	os.WriteFile(filepath.Join(d, "index.php"), []byte("dev"), 0o644)
	sh(t, d, "commit", "-q", "-am", "2")
	return d
}

func TestValidate(t *testing.T) {
	for _, r := range []Repo{
		{URL: "http://x.ro/a.git", Mode: "branch", Branch: "main"},
		{URL: "https://user:pw@x.ro/a.git", Mode: "branch", Branch: "main"},
		{URL: "ext::sh -c id", Mode: "branch", Branch: "main"},
		{URL: "https://x.ro/a.git", Mode: "branch", Branch: "--upload-pack=x"},
		{URL: "https://x.ro/a.git", Mode: "branch", Branch: "a..b"},
		{URL: "https://x.ro/a.git", Mode: "x"},
	} {
		if r.Validate() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	ok := Repo{URL: "https://github.com/o/r.git", Mode: "branch", Branch: "feature/x"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteAndArchive(t *testing.T) {
	AllowFile = true
	defer func() { AllowFile = false }()
	repo := newRepo(t)
	g := &Git{Home: t.TempDir()}
	r := &Repo{URL: "file://" + repo, Mode: "release"}
	ref, sha, err := g.Remote(t.Context(), r)
	if err != nil || ref != "refs/tags/v1.10.0" || len(sha) != 40 {
		t.Fatal(ref, sha, err)
	}
	r = &Repo{URL: "file://" + repo, Mode: "branch", Branch: "dev"}
	ref, sha, err = g.Remote(t.Context(), r)
	if err != nil || ref != "refs/heads/dev" {
		t.Fatal(ref, err)
	}
	if _, _, err := g.Remote(t.Context(), &Repo{URL: "file://" + repo, Mode: "branch", Branch: "nope"}); err == nil {
		t.Fatal("missing branch")
	}
	work, dst := filepath.Join(t.TempDir(), "w"), filepath.Join(t.TempDir(), "a.tar")
	got, err := g.Archive(t.Context(), r, ref, work, dst)
	if err != nil || got != sha {
		t.Fatal(got, err)
	}
	f, _ := os.Open(dst)
	defer f.Close()
	tr := tar.NewReader(f)
	files := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		b, _ := io.ReadAll(tr)
		files[h.Name] = string(b)
	}
	if files["index.php"] != "dev" {
		t.Fatalf("%v", files)
	}
	// Token never in argv; errors don't leak it.
	_, _, err = g.Remote(t.Context(), &Repo{URL: "https://127.0.0.1:1/x.git", Mode: "branch", Branch: "main", Token: "SECRET123"})
	if err == nil || strings.Contains(err.Error(), "SECRET123") {
		t.Fatal(err)
	}
}
