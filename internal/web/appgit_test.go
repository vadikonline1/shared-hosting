package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/gitsync"
)

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 100 && !cond(); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if !cond() {
		t.Fatal("timeout")
	}
}

func TestDockerFromGit(t *testing.T) {
	gitsync.AllowFile = true
	defer func() { gitsync.AllowFile = false }()
	repo := t.TempDir()
	gitRun(t, repo, "init", "-q", "-b", "prod")
	os.WriteFile(filepath.Join(repo, "Dockerfile"), []byte("FROM nginx:alpine\nEXPOSE 8081\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "index.html"), []byte("hi"), 0o644)
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "1")

	e := newEnv(t)
	e.srv.Sites.Git = &gitsync.Git{Home: t.TempDir()}
	e.srv.Sites.GitWork = t.TempDir()
	e.login()
	_, body := e.post("/sites", url.Values{"domain": {"app.ro"}, "kind": {"docker"}, "git_url": {"file://" + repo}, "git_branch": {"prod"}})
	if !strings.Contains(body, "Site creat") || strings.Contains(body, "dar:") {
		i := strings.Index(body, "dar:")
		t.Fatal(body[max(0, i-100):min(len(body), i+300)])
	}
	waitFor(t, func() bool { s, _ := e.srv.Store.Site(1); return s.BuildKind == "dockerfile" })
	apps := e.apps
	if names := apps.built["hpapp-app_ro:git"]; strings.Join(names, ",") != "Dockerfile,index.html" {
		t.Fatalf("build context %v", names)
	}
	sp, ok := apps.specs["hpapp-app_ro"]
	if !ok || sp.Image != "hpapp-app_ro:git" || sp.ContainerPort != 8081 || !apps.running["hpapp-app_ro"] {
		t.Fatalf("%+v", sp)
	}
	if len(apps.pulled) != 0 {
		t.Fatal("pulled a local image")
	}

	// Switch the repository to compose: the project runs through the CLI.
	os.Remove(filepath.Join(repo, "Dockerfile"))
	os.WriteFile(filepath.Join(repo, "compose.yaml"), []byte(`services:
  web:
    build: .
    ports: ["8080:80"]
    volumes: ["./data:/data"]
  db:
    image: postgres:17
    ports: ["5432:5432"]
`), 0o644)
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "2")
	d := t.TempDir()
	fake := filepath.Join(d, "docker")
	os.WriteFile(fake, []byte("#!/bin/sh\necho \"$@\" >> "+d+"/log\nexit 0\n"), 0o755)
	e.srv.Sites.Compose = &docker.Compose{Bin: fake, Host: "unix:///x.sock"}
	if _, body := e.post("/sites/1/git/deploy", url.Values{}); !strings.Contains(body, "Deploy făcut") {
		t.Fatal(body)
	}
	s, _ := e.srv.Store.Site(1)
	if s.BuildKind != "compose" || s.WebService != "web" || s.ContainerPort != 80 {
		t.Fatalf("%+v", s)
	}
	logb, _ := os.ReadFile(filepath.Join(d, "log"))
	if !strings.Contains(string(logb), "compose --project-name hpapp-app-ro") || !strings.Contains(string(logb), "up -d --build --remove-orphans") {
		t.Fatal(string(logb))
	}
	ov, _ := os.ReadFile(filepath.Join(e.srv.Sites.GitWork, "app_ro.override.yml"))
	if !strings.Contains(string(ov), `"127.0.0.1:`) || !strings.Contains(string(ov), ":80\"") || !strings.Contains(string(ov), "\"db\":\n    ports: !reset []") {
		t.Fatal(string(ov))
	}
	if _, ok := apps.specs["hpapp-app_ro"]; ok {
		t.Fatal("old single container kept")
	}

	// Unsafe compose is refused.
	os.WriteFile(filepath.Join(repo, "compose.yaml"), []byte("services:\n  web:\n    image: x\n    volumes: [\"/:/host\"]\n"), 0o644)
	gitRun(t, repo, "commit", "-q", "-am", "3")
	if _, body := e.post("/sites/1/git/deploy", url.Values{}); !strings.Contains(body, "nu e permis") {
		t.Fatal("host mount accepted")
	}
}
