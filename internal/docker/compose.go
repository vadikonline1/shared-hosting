package docker

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ComposeFiles are looked for, in this order, at the top of an app.
var ComposeFiles = []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}

// DetectBuild finds how an app directory is built: "compose" with the
// file name, "dockerfile", or "" when neither exists.
func DetectBuild(dir string) (kind, file string) {
	for _, f := range ComposeFiles {
		if fi, err := os.Lstat(filepath.Join(dir, f)); err == nil && fi.Mode().IsRegular() {
			return "compose", f
		}
	}
	if fi, err := os.Lstat(filepath.Join(dir, "Dockerfile")); err == nil && fi.Mode().IsRegular() {
		return "dockerfile", "Dockerfile"
	}
	return "", ""
}

// TarDir streams dir as a tar archive (regular files and directories
// only; symlinks are skipped), the build context for Build.
func TarDir(dir string) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dir, p)
			if rel == "." || !(d.IsDir() || d.Type().IsRegular()) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			h, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			h.Name = filepath.ToSlash(rel)
			h.Uname, h.Gname, h.Uid, h.Gid = "", "", 0, 0
			h.Mode = int64(openMode(p, info).Perm())
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.CopyN(tw, f, h.Size)
			return err
		})
		if err == nil {
			err = tw.Close()
		}
		pw.CloseWithError(err)
	}()
	return pr
}

// openMode is the mode of a project's file as its author meant it. On the
// server the files are closed to other users, and an upload loses the execute
// bit; in an image that would stop every program that does not run as root.
func openMode(p string, info fs.FileInfo) fs.FileMode {
	m := info.Mode().Perm()
	if info.IsDir() {
		return m | 0o755
	}
	if m&0o100 == 0 {
		if f, err := os.Open(p); err == nil {
			var b [2]byte
			if _, err := io.ReadFull(f, b[:]); err == nil && string(b[:]) == "#!" {
				m |= 0o100
			}
			f.Close()
		}
	}
	if m&0o100 != 0 {
		return m | 0o755
	}
	return m | 0o644
}

// OpenProject gives the files of dir the modes of openMode, for what docker
// compose reads and mounts from there. The folder of the site, above, still
// keeps the server's other users out. Files that the containers made are not
// the panel's and stay as they are, like links.
func OpenProject(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !(d.IsDir() || d.Type().IsRegular()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if m := openMode(p, info); m != info.Mode().Perm() {
			_ = os.Chmod(p, info.Mode()&(fs.ModeSetgid|fs.ModeSticky)|m)
		}
		return nil
	})
}

// Build builds an image from a tar build context (Dockerfile at the top).
func (c *Client) Build(ctx context.Context, contextTar io.Reader, tag string) error {
	q := url.Values{"t": {tag}, "rm": {"1"}, "forcerm": {"1"}, "pull": {"1"}}
	resp, err := c.doRaw(ctx, "POST", "/build", q, "application/x-tar", contextTar)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("docker build: %s", strings.TrimSpace(string(b)))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var last []string
	for sc.Scan() {
		var m struct {
			Stream string `json:"stream"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if m.Error != "" {
			return fmt.Errorf("docker build: %s\n%s", m.Error, strings.Join(last, ""))
		}
		if m.Stream != "" {
			last = append(last, m.Stream)
			if len(last) > 15 {
				last = last[1:]
			}
		}
	}
	return sc.Err()
}

// --- compose ---

// ComposeProject is the parsed part of a compose file hpanel needs.
type ComposeProject struct {
	Services map[string]ComposeService `yaml:"services"`
	Volumes  map[string]any            `yaml:"volumes"`
	Networks map[string]any            `yaml:"networks"`

	// NoCPULimit: the daemon can't limit the processor and would refuse
	// containers that ask for it; Override drops these limits.
	NoCPULimit bool `yaml:"-"`
}

type ComposeService struct {
	Image       string    `yaml:"image"`
	Build       yaml.Node `yaml:"build"`
	Ports       []any     `yaml:"ports"`
	Expose      []any     `yaml:"expose"`
	Privileged  bool      `yaml:"privileged"`
	NetworkMode string    `yaml:"network_mode"`
	Pid         string    `yaml:"pid"`
	Ipc         string    `yaml:"ipc"`
	UsernsMode  string    `yaml:"userns_mode"`
	CapAdd      []string  `yaml:"cap_add"`
	Devices     []any     `yaml:"devices"`
	Volumes     []any     `yaml:"volumes"`
	CPUs        any       `yaml:"cpus"`
	Deploy      any       `yaml:"deploy"`
}

// cpuLimits tells where a service limits its processor.
func (s ComposeService) cpuLimits() (direct, deploy bool) {
	_, deploy = asMap(asMap(asMap(s.Deploy)["resources"])["limits"])["cpus"]
	return s.CPUs != nil, deploy
}

// LimitsCPU reports whether a service limits its processor.
func (p *ComposeProject) LimitsCPU() bool {
	for _, s := range p.Services {
		if a, b := s.cpuLimits(); a || b {
			return true
		}
	}
	return false
}

// ParseCompose reads a compose file and checks it is safe to run for a
// tenant: no privileged or host-namespace services, no devices, no extra
// capabilities, and paths only inside the app directory. Links in it may also
// lead into roots (the secrets that the panel moved elsewhere in the site).
func ParseCompose(dir, file string, roots ...string) (*ComposeProject, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, err
	}
	var p ComposeProject
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %v", file, err)
	}
	if len(p.Services) == 0 {
		return nil, fmt.Errorf("%s nu are niciun serviciu", file)
	}
	if err := checkCompose(b, dir, roots); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for name, s := range p.Services {
		bad := func(what string) error { return fmt.Errorf("serviciul %s: %s nu e permis", name, what) }
		switch {
		case s.Privileged:
			return nil, bad("privileged")
		case s.NetworkMode != "" && !strings.HasPrefix(s.NetworkMode, "service:") && s.NetworkMode != "bridge" && s.NetworkMode != "none":
			return nil, bad("network_mode " + s.NetworkMode)
		case s.Pid != "" || s.Ipc != "" && s.Ipc != "private" && s.Ipc != "shareable" && s.Ipc != "none" || s.UsernsMode != "":
			return nil, bad("pid/ipc/userns")
		case len(s.CapAdd) > 0:
			return nil, bad("cap_add")
		case len(s.Devices) > 0:
			return nil, bad("devices")
		}
		for _, v := range s.Volumes {
			src := ""
			switch x := v.(type) {
			case string:
				src, _, _ = strings.Cut(x, ":")
				if !strings.Contains(x, ":") {
					src = "" // anonymous volume
				}
			case map[string]any:
				if t, _ := x["type"].(string); t == "bind" {
					src, _ = x["source"].(string)
					if src == "" {
						return nil, bad("bind fără sursă")
					}
				}
			}
			if src == "" || !(strings.HasPrefix(src, ".") || strings.HasPrefix(src, "/") || strings.HasPrefix(src, "~") || strings.HasPrefix(src, "$")) {
				continue // named volume
			}
			if strings.HasPrefix(src, "/") || strings.HasPrefix(src, "~") || strings.HasPrefix(src, "$") || strings.Contains(src, "..") {
				return nil, bad("montarea " + src + " (doar căi relative din aplicație)")
			}
		}
	}
	return &p, nil
}

// WebService picks the service the site's domain is proxied to: the one
// named, else web/app/frontend/nginx, else the first with ports, else the
// first by name. Returns it with its container port (0 = unknown).
func (p *ComposeProject) WebService(want string) (string, int, error) {
	if want != "" {
		if _, ok := p.Services[want]; !ok {
			return "", 0, fmt.Errorf("serviciul %q nu există în compose", want)
		}
		return want, p.port(want), nil
	}
	names := make([]string, 0, len(p.Services))
	for n := range p.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, pref := range []string{"web", "app", "frontend", "nginx"} {
		if _, ok := p.Services[pref]; ok {
			return pref, p.port(pref), nil
		}
	}
	for _, n := range names {
		if len(p.Services[n].Ports) > 0 {
			return n, p.port(n), nil
		}
	}
	return names[0], p.port(names[0]), nil
}

func (p *ComposeProject) port(name string) int {
	s := p.Services[name]
	for _, v := range append(append([]any{}, s.Ports...), s.Expose...) {
		switch x := v.(type) {
		case int:
			return x
		case string:
			x, _, _ = strings.Cut(x, "/")
			parts := strings.Split(x, ":")
			last := parts[len(parts)-1]
			last, _, _ = strings.Cut(last, "-")
			if n, err := strconv.Atoi(last); err == nil {
				return n
			}
		case map[string]any:
			if n, ok := x["target"].(int); ok {
				return n
			}
		}
	}
	return 0
}

// Override is the compose override hpanel adds: only the web service is
// published, on 127.0.0.1:hostPort; other services publish nothing. Names
// chosen in the file are dropped: two projects could ask for the same one.
func (p *ComposeProject) Override(web string, hostPort, port int) []byte {
	var b bytes.Buffer
	b.WriteString("services:\n")
	names := make([]string, 0, len(p.Services))
	for n := range p.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		q, _ := json.Marshal(n)
		fmt.Fprintf(&b, "  %s:\n", q)
		if n == web {
			fmt.Fprintf(&b, "    ports: !override\n      - \"127.0.0.1:%d:%d\"\n", hostPort, port)
		} else {
			b.WriteString("    ports: !reset []\n")
		}
		b.WriteString("    container_name: !reset null\n    restart: unless-stopped\n")
		if direct, deploy := p.Services[n].cpuLimits(); p.NoCPULimit {
			if direct {
				b.WriteString("    cpus: !reset null\n")
			}
			if deploy {
				b.WriteString("    deploy:\n      resources:\n        limits:\n          cpus: !reset null\n")
			}
		}
	}
	return b.Bytes()
}

// OwnNames continues Override: volumes and networks get the project's own
// names, so a project cannot open the data of another by naming it.
func (p *ComposeProject) OwnNames(project string) []byte {
	var b bytes.Buffer
	for _, k := range []struct {
		kind  string
		items map[string]any
	}{{"volumes", p.Volumes}, {"networks", p.Networks}} {
		if len(k.items) == 0 {
			continue
		}
		fmt.Fprintf(&b, "%s:\n", k.kind)
		names := make([]string, 0, len(k.items))
		for n := range k.items {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			q, _ := json.Marshal(n)
			own, _ := json.Marshal(project + "_" + n)
			fmt.Fprintf(&b, "  %s:\n    name: %s\n", q, own)
		}
	}
	return b.Bytes()
}

// Compose runs the docker compose CLI against the apps daemon.
type Compose struct {
	Bin  string // "docker"
	Host string // DOCKER_HOST, e.g. unix:///run/hpapps/docker.sock
}

// Run executes "docker compose -p project -f file -f override <args>" in dir.
func (c *Compose) Run(ctx context.Context, dir, project string, files []string, args ...string) (string, error) {
	if c == nil {
		return "", errors.New("docker compose nu e instalat")
	}
	full := []string{"compose", "--project-name", project, "--project-directory", dir}
	for _, f := range files {
		full = append(full, "-f", f)
	}
	cmd := exec.CommandContext(ctx, c.Bin, append(full, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir(), "DOCKER_HOST=" + c.Host}
	out, err := cmd.CombinedOutput()
	s := string(out)
	if len(s) > 3000 {
		s = s[len(s)-3000:]
	}
	if err != nil {
		return s, fmt.Errorf("docker compose %s: %v\n%s", args[0], err, s)
	}
	return s, nil
}

// DockerfilePort returns the first EXPOSE port of dir/Dockerfile (0 if none).
func DockerfilePort(dir string) int {
	b, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.EqualFold(f[0], "EXPOSE") {
			p, _, _ := strings.Cut(f[1], "/")
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
				return n
			}
		}
	}
	return 0
}
