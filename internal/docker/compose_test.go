package docker

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompose(t *testing.T) {
	d := t.TempDir()
	if k, _ := DetectBuild(d); k != "" {
		t.Fatal(k)
	}
	os.WriteFile(filepath.Join(d, "Dockerfile"), []byte("FROM x\nexpose 3000/tcp\n"), 0o644)
	if k, _ := DetectBuild(d); k != "dockerfile" || DockerfilePort(d) != 3000 {
		t.Fatal("dockerfile")
	}
	os.WriteFile(filepath.Join(d, "docker-compose.yml"), []byte(`services:
  api:
    image: a
    expose: ["9000"]
  front:
    image: b
    ports:
      - target: 3000
        published: 80
    volumes: ["./data:/d", "named:/x"]
`), 0o644)
	k, f := DetectBuild(d)
	if k != "compose" || f != "docker-compose.yml" {
		t.Fatal(k, f)
	}
	p, err := ParseCompose(d, f)
	if err != nil {
		t.Fatal(err)
	}
	if s, port, _ := p.WebService(""); s != "front" || port != 3000 {
		t.Fatal(s, port)
	}
	if s, port, _ := p.WebService("api"); s != "api" || port != 9000 {
		t.Fatal(s, port)
	}
	if _, _, err := p.WebService("nope"); err == nil {
		t.Fatal("missing service")
	}
	ov := string(p.Override("front", 20001, 3000))
	if !strings.Contains(ov, "\"front\":\n    ports: !override\n      - \"127.0.0.1:20001:3000\"") || !strings.Contains(ov, "\"api\":\n    ports: !reset []") {
		t.Fatal(ov)
	}
	out := t.TempDir()
	os.Symlink(out, filepath.Join(d, "out"))
	good := `services:
  web:
    build: {context: ./backend, dockerfile: Dockerfile.prod, args: {A: "${A}"}}
    container_name: shop
    env_file: [.env, {path: ./more.env, required: false}]
    ports: ["${PORT:-80}:3000"]
    security_opt: ["no-new-privileges:true"]
    volumes: [".:/src", "./data/up:/up", "pg:/pg", {type: bind, source: ./conf, target: /c}]
volumes:
  pg: {name: shared}
secrets:
  s: {file: ./secret.txt}
`
	os.WriteFile(filepath.Join(d, "compose.yaml"), []byte(good), 0o644)
	p, err = ParseCompose(d, "compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Binds(), " "); got != "data/up conf" {
		t.Fatal(got)
	}
	if got := string(p.OwnNames("proj")); got != "volumes:\n  \"pg\":\n    name: \"proj_pg\"\n" {
		t.Fatal(got)
	}
	// A link out of the project is fine only where the caller allows it.
	os.WriteFile(filepath.Join(d, "compose.yaml"), []byte("services:\n  a:\n    image: x\n    env_file: out\n"), 0o644)
	if _, err := ParseCompose(d, "compose.yaml", out); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"services:\n  a:\n    image: x\n    privileged: true\n",
		"services:\n  a:\n    image: x\n    network_mode: host\n",
		"services:\n  a:\n    image: x\n    pid: host\n",
		"services:\n  a:\n    image: x\n    cap_add: [SYS_ADMIN]\n",
		"services:\n  a:\n    image: x\n    devices: [\"/dev/sda:/dev/sda\"]\n",
		"services:\n  a:\n    image: x\n    volumes: [\"/etc:/etc\"]\n",
		"services:\n  a:\n    image: x\n    volumes: [\"../../:/x\"]\n",
		"services:\n  a:\n    image: x\n    volumes: [{type: bind, source: /, target: /h}]\n",
		"services:\n  a:\n    image: x\n    volumes: [\"${HOME}:/h\"]\n",
		"services: {}\n",
		"services:\n  a:\n    image: x\n---\nservices:\n  a:\n    privileged: true\n",
		"include: [other.yml]\nservices:\n  a:\n    image: x\n",
		"services:\n  a:\n    provider: {type: sh}\n",
		"services:\n  a:\n    image: x\n    ipc: \"${M}\"\n",
		"services:\n  a:\n    image: x\n    extends: {file: /etc/x.yml, service: b}\n",
		"services:\n  a:\n    image: x\n    env_file: /etc/hpanel/hpanel.env\n",
		"services:\n  a:\n    image: x\n    env_file: [{path: out/secret}]\n",
		"services:\n  a:\n    image: x\n    security_opt: [\"seccomp:unconfined\"]\n",
		"services:\n  a:\n    image: x\n    volumes: [{type: \"${T}\", source: /, target: /h}]\n",
		"services:\n  a:\n    image: x\n    volumes: [\"./out:/h\"]\n",
		"services:\n  a:\n    build: /var/lib/hpanel\n",
		"services:\n  a:\n    build: ../..\n",
		"services:\n  a:\n    build: {context: out}\n",
		"services:\n  a:\n    build: {context: ., dockerfile: /etc/passwd}\n",
		"services:\n  a:\n    build: {context: ., additional_contexts: {x: /etc}}\n",
		"services:\n  a:\n    build: {context: ., cache_to: [\"type=local,dest=/tmp/x\"]}\n",
		"services:\n  a:\n    image: x\nvolumes: {d: {driver_opts: {type: none, o: bind, device: /}}}\n",
		"services:\n  a:\n    image: x\nvolumes: {d: {external: true}}\n",
		"services:\n  a:\n    image: x\nsecrets: {s: {file: /etc/passwd}}\n",
	} {
		os.WriteFile(filepath.Join(d, "compose.yaml"), []byte(bad), 0o644)
		if _, err := ParseCompose(d, "compose.yaml"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestOverrideCPU(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "compose.yaml"), []byte(`services:
  a: {image: x, cpus: 1.5}
  b: {image: x, deploy: {resources: {limits: {cpus: "0.5", memory: 64M}}}}
  c: {image: x, deploy: {replicas: 1}}
`), 0o644)
	p, err := ParseCompose(d, "compose.yaml")
	if err != nil || !p.LimitsCPU() {
		t.Fatal(p, err)
	}
	if strings.Contains(string(p.Override("a", 1, 2)), "cpus") {
		t.Fatal("dropped although the server can apply them")
	}
	p.NoCPULimit = true
	if o := string(p.Override("a", 1, 2)); strings.Count(o, "cpus: !reset null") != 2 || strings.Count(o, "deploy:") != 1 {
		t.Fatal(o)
	}
}

// Programs in a container often do not run as root: they must read what was
// copied from a folder that is closed to the server's other users.
func TestOpenProject(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "conf"), 0o700)
	os.WriteFile(filepath.Join(dir, "conf/app.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(dir, "start.sh"), []byte("#!/bin/sh\n"), 0o640)
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("x"), 0o600)
	os.Symlink(outside, filepath.Join(dir, "link"))
	want := map[string]os.FileMode{"conf": 0o755, "conf/app.json": 0o644, "start.sh": 0o755}
	rd := tar.NewReader(TarDir(dir))
	got := map[string]os.FileMode{}
	for {
		h, err := rd.Next()
		if err != nil {
			break
		}
		got[strings.TrimSuffix(h.Name, "/")] = os.FileMode(h.Mode)
	}
	if len(got) != len(want) {
		t.Fatalf("archive: %v", got)
	}
	OpenProject(dir)
	for n, m := range want {
		fi, err := os.Stat(filepath.Join(dir, n))
		if err != nil || fi.Mode().Perm() != m || got[n] != m {
			t.Errorf("%s: %v on disk, %v in the image, want %v", n, fi.Mode().Perm(), got[n], m)
		}
	}
	if fi, _ := os.Stat(outside); fi.Mode().Perm() != 0o600 {
		t.Error("a link's target was opened")
	}
}
