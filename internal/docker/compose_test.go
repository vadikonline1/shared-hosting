package docker

import (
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
	} {
		os.WriteFile(filepath.Join(d, "compose.yaml"), []byte(bad), 0o644)
		if _, err := ParseCompose(d, "compose.yaml"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
