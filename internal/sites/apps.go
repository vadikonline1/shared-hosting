package sites

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/validate"
)

// Containers is the part of the Docker client the manager uses.
type Containers interface {
	Pull(ctx context.Context, image string) error
	ImageDigest(ctx context.Context, image string) (string, error)
	RemoveImage(ctx context.Context, image string) error
	Create(ctx context.Context, s docker.Spec) (string, error)
	Start(ctx context.Context, name string) error
	Stop(ctx context.Context, name string) error
	Restart(ctx context.Context, name string) error
	Remove(ctx context.Context, name string) error
	Inspect(ctx context.Context, name string) (docker.State, error)
	Logs(ctx context.Context, name string, tail int) (string, error)
	ProjectLogs(ctx context.Context, project string, tail int) (string, error)
	CPULimits(ctx context.Context) (bool, error)
	Own(ctx context.Context, name string, dirs map[string]string) ([]string, error)
	CopyLogs(ctx context.Context, name string, w io.Writer) error
	Build(ctx context.Context, contextTar io.Reader, tag string) error
	RunOnce(ctx context.Context, s docker.Spec, answers ...docker.Answer) (string, error)
}

var (
	NodeVersions = []string{"24", "22", "20"}
	imageRe      = regexp.MustCompile(`^[a-z0-9]+([._/-][a-z0-9]+)*(:[A-Za-z0-9._-]{1,128})?$`)
	envKeyRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	mountRe      = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
	ErrNoApps    = errors.New("aplicațiile Docker/Node.js nu sunt activate pe acest server")
)

func containerName(s *store.Site) string {
	if s.BuildKind == "compose" && s.WebService != "" {
		// docker compose names containers <project>-<service>-<n>.
		return composeProject(s) + "-" + s.WebService + "-1"
	}
	return "hpapp-" + s.Slug
}

func composeProject(s *store.Site) string { return "hpapp-" + strings.ReplaceAll(s.Slug, "_", "-") }

// ParseEnv checks KEY=VALUE lines (blank lines and # comments allowed).
func ParseEnv(text string) ([]string, error) {
	var out []string
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !envKeyRe.MatchString(k) {
			return nil, fmt.Errorf("variabilă de mediu invalidă pe linia %d", i+1)
		}
		out = append(out, k+"="+v)
	}
	return out, nil
}

// ValidateUpstream accepts host:port where host is an IP or a hostname.
func ValidateUpstream(s string) (string, error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(s, "http://"), "https://"))
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", errors.New("upstream invalid: folosește host:port, de ex. 127.0.0.1:3000")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", errors.New("port invalid")
	}
	if net.ParseIP(host) == nil && host != "localhost" {
		if _, err := validate.Domain(host); err != nil {
			return "", errors.New("host invalid în upstream")
		}
	}
	return net.JoinHostPort(host, port), nil
}

// fillApp validates and copies the app/proxy fields for a new site.
func (m *Manager) fillApp(site *store.Site, o CreateOpts) error {
	switch o.Kind {
	case "proxy":
		up, err := ValidateUpstream(o.Upstream)
		if err != nil {
			return err
		}
		site.Upstream = up
	case "node", "docker":
		if m.Apps == nil {
			return ErrNoApps
		}
		env, err := ParseEnv(o.Env)
		if err != nil {
			return err
		}
		site.Env = strings.Join(env, "\n")
		site.Cmd = strings.TrimSpace(o.Cmd)
		if o.Kind == "node" {
			v := o.NodeVersion
			ok := false
			for _, nv := range NodeVersions {
				ok = ok || nv == v
			}
			if !ok {
				return errors.New("versiune Node.js nesuportată")
			}
			site.Image = "node:" + v + "-alpine"
			if site.Cmd == "" {
				site.Cmd = "npm install --omit=dev && exec npm start"
			}
			return nil
		}
		if o.AppSource == "git" {
			// Built from the repository: compose file or Dockerfile.
			site.AppSource = "git"
			if o.ContainerPort < 0 || o.ContainerPort > 65535 {
				return errors.New("port invalid")
			}
			site.ContainerPort = o.ContainerPort
			if ws := strings.TrimSpace(o.WebService); ws != "" {
				if !envKeyRe.MatchString(strings.ReplaceAll(ws, "-", "_")) {
					return errors.New("nume de serviciu compose invalid")
				}
				site.WebService = ws
			}
			return nil
		}
		img := strings.TrimSpace(o.Image)
		if !imageRe.MatchString(img) {
			return errors.New("nume de imagine Docker invalid (ex: nginx:alpine, ghcr.io/org/app:1.2)")
		}
		site.Image = img
		if o.ContainerPort < 1 || o.ContainerPort > 65535 {
			return errors.New("portul containerului e obligatoriu (1-65535)")
		}
		site.ContainerPort = o.ContainerPort
		if mp := strings.TrimSpace(o.MountPath); mp != "" {
			if !mountRe.MatchString(mp) || strings.Contains(mp, "..") {
				return errors.New("calea de montare trebuie să fie absolută, ex: /data")
			}
			site.MountPath = mp
		}
	}
	return nil
}

// freePort picks an unused port in the configured range. Caller holds m.mu.
func (m *Manager) freePort() (int, error) {
	used, err := m.Store.UsedHostPorts()
	if err != nil {
		return 0, err
	}
	for p := m.PortMin; p <= m.PortMax; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, errors.New("nu mai sunt porturi libere pentru aplicații")
}

func (m *Manager) spec(site *store.Site) (docker.Spec, error) {
	root := m.OLS.SiteRoot(site.Domain)
	if m.HostSites != "" {
		root = filepath.Join(m.HostSites, site.Domain)
	}
	env, err := ParseEnv(site.Env)
	if err != nil {
		return docker.Spec{}, err
	}
	s := docker.Spec{
		Name:          containerName(site),
		Image:         site.Image,
		Env:           env,
		ContainerPort: site.ContainerPort,
		HostPort:      site.HostPort,
		NetworkMode:   m.AppsNetwork,
		Labels:        map[string]string{"hpanel.site": site.Domain},
		MemoryBytes:   1 << 30,
		PidsLimit:     512,
	}
	switch site.Kind {
	case "node":
		s.Env = append(s.Env, "PORT="+strconv.Itoa(site.ContainerPort), "HOST=0.0.0.0", "NODE_ENV=production")
		s.WorkingDir = "/app"
		s.Binds = []string{filepath.Join(root, "app") + ":/app"}
		s.Binds = append(s.Binds, m.privateBind(site, root)...)
		s.Cmd = []string{"sh", "-c", site.Cmd}
	case "docker":
		if site.Cmd != "" {
			s.Cmd = []string{"sh", "-c", site.Cmd}
		}
		if site.MountPath != "" {
			s.Binds = []string{filepath.Join(root, "data") + ":" + site.MountPath}
		}
		s.Binds = append(s.Binds, m.privateBind(site, root)...)
	}
	return s, nil
}

// Deploy (re)creates the site's container from its current settings:
// pull the image, replace the old container, start the new one.
func (m *Manager) Deploy(ctx context.Context, id int64) error {
	if m.Apps == nil {
		return ErrNoApps
	}
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if !site.IsApp() {
		return errors.New("site-ul nu este o aplicație")
	}
	if err := m.Services.Ensure(ctx, "apps", 90*time.Second); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	if IsCloud(site) { // not a new version: that needs the steps of an update
		if !CloudInstalled(site) {
			return errors.New("OpenCloud nu e instalat încă")
		}
		return m.startCloud(ctx, site, m.Cloud(site).Config, func(string) {})
	}
	built := false
	if site.AppSource == "git" {
		done, err := m.buildFromGit(ctx, site)
		if err != nil || done {
			return err
		}
		built = true
	}
	spec, err := m.spec(site)
	if err != nil {
		return err
	}
	if !built {
		if err := m.Apps.Pull(ctx, site.Image); err != nil {
			return err
		}
	}
	if err := m.Apps.Remove(ctx, spec.Name); err != nil {
		return err
	}
	if _, err := m.Apps.Create(ctx, spec); err != nil {
		return err
	}
	return m.Apps.Start(ctx, spec.Name)
}

// AppAction runs start, stop or restart on the site's container.
func (m *Manager) AppAction(ctx context.Context, id int64, action string) error {
	if m.Apps == nil {
		return ErrNoApps
	}
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if site.BuildKind == "compose" {
		return m.composeAction(ctx, site, action)
	}
	if IsCloud(site) {
		if !CloudInstalled(site) {
			return errors.New("OpenCloud nu e instalat încă")
		}
		if _, busy := cloudRuns.Load(id); busy {
			return errors.New("o operație rulează acum: încearcă după ce se termină")
		}
	}
	name := containerName(site)
	switch action {
	case "start":
		err = m.Apps.Start(ctx, name)
	case "restart":
		err = m.Apps.Restart(ctx, name)
	case "stop":
		return m.Apps.Stop(ctx, name)
	case "deploy":
		return m.Deploy(ctx, id)
	default:
		return errors.New("acțiune necunoscută")
	}
	// The container is gone (Docker's data lost, or it was never created):
	// the site's settings are enough to make it again.
	if errors.Is(err, docker.ErrNoSuchContainer) {
		return m.Deploy(ctx, id)
	}
	return err
}

func (m *Manager) AppState(ctx context.Context, site *store.Site) (docker.State, error) {
	if m.Apps == nil || !site.IsApp() {
		return docker.State{}, nil
	}
	return m.Apps.Inspect(ctx, containerName(site))
}

func (m *Manager) AppLogs(ctx context.Context, site *store.Site, lines int) (string, error) {
	if m.Apps == nil || !site.IsApp() {
		return "", nil
	}
	return m.Apps.Logs(ctx, containerName(site), lines)
}

// CopyAppLogs writes all the container's logs to w.
func (m *Manager) CopyAppLogs(ctx context.Context, site *store.Site, w io.Writer) error {
	if m.Apps == nil || !site.IsApp() {
		return errors.New("site-ul nu are container")
	}
	return m.Apps.CopyLogs(ctx, containerName(site), w)
}

// AppUpdate is the editable part of an app or proxy site.
type AppUpdate struct {
	Upstream, Image, Cmd, Env, MountPath string
	ContainerPort                        int
}

// UpdateApp saves new settings and redeploys (apps) or re-renders (proxy).
func (m *Manager) UpdateApp(ctx context.Context, id int64, u AppUpdate) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if IsCloud(site) {
		return errors.New("setările se schimbă din pagina OpenCloud")
	}
	switch site.Kind {
	case "proxy":
		up, err := ValidateUpstream(u.Upstream)
		if err != nil {
			return err
		}
		site.Upstream = up
	case "node", "docker":
		env, err := ParseEnv(u.Env)
		if err != nil {
			return err
		}
		site.Env = strings.Join(env, "\n")
		site.Cmd = strings.TrimSpace(u.Cmd)
		if site.Kind == "docker" {
			tmp := &store.Site{}
			if err := m.fillApp(tmp, CreateOpts{Kind: "docker", Image: u.Image, ContainerPort: u.ContainerPort, MountPath: u.MountPath, Env: u.Env}); err != nil {
				return err
			}
			site.Image, site.ContainerPort = tmp.Image, tmp.ContainerPort
			if tmp.MountPath != "" && site.MountPath == "" {
				dir := filepath.Join(m.OLS.SiteRoot(site.Domain), "data")
				if err := os.MkdirAll(dir, 0o775); err != nil {
					return err
				}
				m.grantApps(dir)
			}
			site.MountPath = tmp.MountPath
		} else if site.Cmd == "" {
			site.Cmd = "npm install --omit=dev && exec npm start"
		}
	default:
		return errors.New("site-ul nu are setări de aplicație")
	}
	if err := m.Store.UpdateApp(site); err != nil {
		return err
	}
	if site.IsApp() {
		if err := m.Deploy(ctx, id); err != nil {
			return err
		}
	}
	return m.Apply()
}

const samplePackage = `{
  "name": "app",
  "version": "1.0.0",
  "private": true,
  "scripts": { "start": "node index.js" }
}
`

const sampleIndex = `// Exemplu creat de hpanel. Înlocuiește cu aplicația ta.
// Aplicația trebuie să asculte pe process.env.PORT.
const http = require("http");
const port = process.env.PORT || 3000;
http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("Salut de la Node.js " + process.version + " pe %s\n");
}).listen(port, process.env.HOST || "0.0.0.0", () => console.log("ascult pe " + port));
`

func writeNodeSample(dir, domain string) error {
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(samplePackage), 0o664); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "index.js"), []byte(fmt.Sprintf(sampleIndex, domain)), 0o664)
}
