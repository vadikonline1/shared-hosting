package sites

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Every domain of a PHP or static site chooses how the project in its
// directory runs: as a website, in Docker, or both (the website, with the
// containers under one path). A site of the Docker kind has its code in app/
// instead, and nothing of this.

// DomainDocker modes.
const (
	ModeWebsite = ""
	ModeDocker  = "docker"
	ModeBoth    = "both"
)

var (
	dockLocks   sync.Map // "site/host" -> *sync.Mutex
	mountPathRe = regexp.MustCompile(`^(/[A-Za-z0-9_][A-Za-z0-9._-]*){1,4}/$`)
	projectRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*){0,3}$`)
	serviceRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

	// DockerSettle is how long a container must run before it counts as
	// started: one that stops at once has a wrong command or setting.
	DockerSettle = 4 * time.Second
)

// dockerKey names a domain's containers, image, volumes and override file.
func dockerKey(site *store.Site, hostID int64) string {
	return composeProject(site) + "-h" + strconv.FormatInt(hostID, 10)
}

func dockerContainer(site *store.Site, d *store.DomainDocker) string {
	if d.Build == "compose" {
		return dockerKey(site, d.HostID) + "-" + d.RunService + "-1"
	}
	return dockerKey(site, d.HostID)
}

// dockerDomain is one domain with its directory.
type dockerDomain struct {
	site    *store.Site
	id      int64
	host    string
	docRoot string
	stopped bool
}

// dockerDomains lists the domains of a site that have the choice: an
// application answers for the own domain of the other kinds of site.
func (m *Manager) dockerDomains(site *store.Site) ([]dockerDomain, error) {
	hosts, err := m.Store.SiteHosts(site.ID)
	if err != nil {
		return nil, err
	}
	var out []dockerDomain
	if site.Kind == "php" || site.Kind == "static" {
		out = append(out, dockerDomain{site, 0, site.Domain, site.DocRoot(), site.Stopped()})
	}
	for _, h := range hosts {
		out = append(out, dockerDomain{site, h.ID, h.Host, h.DocRoot(), site.Suspended || h.Stopped})
	}
	return out, nil
}

func (m *Manager) dockerDomain(siteID, hostID int64) (*dockerDomain, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return nil, err
	}
	list, err := m.dockerDomains(site)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].id == hostID {
			return &list[i], nil
		}
	}
	return nil, store.ErrNotFound
}

// DockerView is what the panel shows for one domain.
type DockerView struct {
	store.DomainDocker
	Host, DocRoot string
	// Found is the file that makes the project a Docker one ("" = none), in
	// the folder FoundDir of the domain's own ("" = directly there).
	// Asked: the user has chosen already, so it is not news.
	Found, FoundDir string
	Asked           bool
	Services        []string
	NoCPULimit      bool // the limits in the compose file are not applied here
	State           docker.State
	StateErr        string
}

// findDocker looks for a domain's Docker project: in the folder that was
// chosen, then in the domain's own and in the folders directly in it, where a
// compose file goes before a Dockerfile.
func (m *Manager) findDocker(x *dockerDomain, chosen string) (dir, kind, file string) {
	top := ""
	for _, d := range []string{chosen, ""} {
		p, err := m.projectDir(x, d)
		if err != nil {
			continue
		}
		if kind, file := docker.DetectBuild(p); file != "" {
			return d, kind, file
		}
		top = p
	}
	if top == "" {
		return "", "", ""
	}
	if x.docRoot == files.PublicDir {
		return "", "", "" // the folders in it can be other domains
	}
	list, _ := os.ReadDir(top)
	for _, e := range list {
		n := e.Name()
		if !e.IsDir() || n == "node_modules" || n == "vendor" || !projectRe.MatchString(n) {
			continue
		}
		if k, f := docker.DetectBuild(filepath.Join(top, n)); k == "compose" {
			return n, k, f
		} else if f != "" && file == "" {
			dir, kind, file = n, k, f
		}
	}
	return dir, kind, file
}

// DockerViews lists the domains of a site that have a Docker project or run in
// Docker, with their choice; the others are only websites. Without state
// the Docker daemon is not asked.
func (m *Manager) DockerViews(ctx context.Context, site *store.Site, state bool) []DockerView {
	if m.Apps == nil {
		return nil
	}
	list, err := m.dockerDomains(site)
	if err != nil {
		return nil
	}
	rows, err := m.Store.DomainDockers(site.ID)
	if err != nil {
		return nil
	}
	var out []DockerView
	for _, x := range list {
		v := DockerView{Host: x.host, DocRoot: x.docRoot}
		if i := slices.IndexFunc(rows, func(d store.DomainDocker) bool { return d.HostID == x.id }); i >= 0 {
			v.DomainDocker, v.Asked = rows[i], true
		}
		v.SiteID, v.HostID = site.ID, x.id
		dir, kind, file := m.findDocker(&x, v.Dir)
		if file != "" {
			v.Found, v.FoundDir = file, dir
			if v.Mode == ModeWebsite {
				v.Dir = dir
			}
			if dir, err := m.projectDir(&x, dir); err == nil && kind == "compose" {
				if p, err := docker.ParseCompose(dir, file, m.secretsRoot(site)); err == nil {
					for n := range p.Services {
						v.Services = append(v.Services, n)
					}
					slices.Sort(v.Services)
					v.NoCPULimit = state && v.Mode != ModeWebsite && m.noCPULimit(ctx, p)
				}
			}
		}
		if v.Found == "" && v.Mode == ModeWebsite {
			continue
		}
		if state && v.Mode != ModeWebsite && v.Build != "" {
			if v.State, err = m.Apps.Inspect(ctx, dockerContainer(site, &v.DomainDocker)); err != nil {
				v.StateErr = err.Error()
			}
		}
		out = append(out, v)
	}
	return out
}

// HasDocker tells whether a site has something to show about Docker.
func (m *Manager) HasDocker(site *store.Site) bool {
	return len(m.DockerViews(context.Background(), site, false)) > 0
}

// File is the found file, from the domain's folder.
func (v DockerView) File() string { return path.Join(v.FoundDir, v.Found) }

// DockerFound are the domains whose directory holds a Docker project that
// nobody has chosen how to run.
func (m *Manager) DockerFound(site *store.Site) []DockerView {
	return slices.DeleteFunc(m.DockerViews(context.Background(), site, false), func(v DockerView) bool { return v.Asked })
}

// secretsRoot is where links to the site's moved secrets lead.
func (m *Manager) secretsRoot(site *store.Site) string {
	p := filepath.Join(m.OLS.SiteRoot(site.Domain), files.MovedDir)
	if _, err := os.Stat(p); err != nil {
		return m.OLS.SiteRoot(site.Domain) + "/" + files.PublicDir
	}
	return p
}

// projectDir is the directory of a domain's Docker project. Links are
// followed, but not out of the domain's own directory: the panel reads it.
func (m *Manager) projectDir(x *dockerDomain, dir string) (string, error) {
	root, err := filepath.EvalSymlinks(m.OLS.SiteRoot(x.site.Domain))
	if err != nil {
		return "", err
	}
	want := filepath.Join(root, x.docRoot)
	p, err := filepath.EvalSymlinks(filepath.Join(want, dir))
	if err != nil {
		return "", fmt.Errorf("folderul %s nu există", path.Join(x.docRoot, dir))
	}
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() || p != want && !strings.HasPrefix(p, want+"/") {
		return "", fmt.Errorf("%s nu e un folder al domeniului", path.Join(x.docRoot, dir))
	}
	return p, nil
}

// DockerOpts is the form of one domain.
type DockerOpts struct {
	Mode, Path, Dir, Service, Env, MountPath string
	Port                                     int
}

func (o *DockerOpts) check() error {
	if o.Mode != ModeWebsite && o.Mode != ModeDocker && o.Mode != ModeBoth {
		return errors.New("alege: website, Docker sau ambele")
	}
	o.Dir = strings.Trim(strings.TrimSpace(o.Dir), "/")
	if o.Dir != "" && !projectRe.MatchString(o.Dir) {
		return errors.New("folderul proiectului Docker e invalid (ex: backend)")
	}
	if o.Path = strings.TrimSpace(o.Path); o.Path != "" {
		if o.Path = "/" + strings.Trim(o.Path, "/") + "/"; !mountPathRe.MatchString(o.Path) {
			return errors.New("adresa pentru Docker e invalidă (ex: /api/)")
		}
	}
	if o.Mode == ModeBoth && o.Path == "" {
		return errors.New("scrie la ce adresă răspunde Docker (ex: /api/); restul domeniului rămâne website")
	}
	if o.Service = strings.TrimSpace(o.Service); o.Service != "" && !serviceRe.MatchString(o.Service) {
		return errors.New("nume de serviciu compose invalid")
	}
	if o.Port < 0 || o.Port > 65535 {
		return errors.New("port invalid")
	}
	env, err := ParseEnv(o.Env)
	if err != nil {
		return err
	}
	o.Env = strings.Join(env, "\n")
	if o.MountPath = strings.TrimSpace(o.MountPath); o.MountPath != "" && (!mountRe.MatchString(o.MountPath) || strings.Contains(o.MountPath, "..")) {
		return errors.New("calea de montare trebuie să fie absolută, ex: /data")
	}
	return nil
}

func (m *Manager) lockDocker(siteID, hostID int64) (func(), error) {
	v, _ := dockLocks.LoadOrStore(fmt.Sprintf("%d/%d", siteID, hostID), &sync.Mutex{})
	mu := v.(*sync.Mutex)
	if !mu.TryLock() {
		return nil, errors.New("o operație Docker rulează acum pe acest domeniu: încearcă după ce se termină")
	}
	return mu.Unlock, nil
}

// SetDomainDocker saves how a domain's project runs and makes it so. The
// website answers until the containers have started well once.
func (m *Manager) SetDomainDocker(ctx context.Context, siteID, hostID int64, o DockerOpts) error {
	if m.Apps == nil {
		return ErrNoApps
	}
	if err := o.check(); err != nil {
		return err
	}
	x, err := m.dockerDomain(siteID, hostID)
	if err != nil {
		return err
	}
	if o.Mode != ModeWebsite && x.docRoot == files.PublicDir {
		return fmt.Errorf("mută întâi fișierele lui %s în folderul lui (tab-ul Domenii): acum sunt la un loc cu ale celorlalte domenii", x.host)
	}
	unlock, err := m.lockDocker(siteID, hostID)
	if err != nil {
		return err
	}
	defer unlock()
	d, err := m.Store.DomainDocker(siteID, hostID)
	if errors.Is(err, store.ErrNotFound) {
		d, err = &store.DomainDocker{SiteID: siteID, HostID: hostID}, nil
	}
	if err != nil {
		return err
	}
	if o.Mode == ModeWebsite {
		return m.dockerOff(ctx, x, d)
	}
	wasWhole := d.Whole()
	d.Mode, d.Path, d.Dir, d.Service, d.Port, d.Env, d.MountPath = o.Mode, o.Path, o.Dir, o.Service, o.Port, o.Env, o.MountPath
	m.mu.Lock()
	if d.HostPort == 0 {
		d.HostPort, err = m.freePort()
	}
	if err == nil {
		err = m.Store.SaveDomainDocker(d)
	}
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if wasWhole && d.Mode == ModeBoth {
		m.SweepSecretsLogged(siteID) // the directory is public again
	}
	return m.startDomain(ctx, x, d)
}

// dockerOff makes a domain only a website again. The settings and the data
// in the containers' volumes stay.
func (m *Manager) dockerOff(ctx context.Context, x *dockerDomain, d *store.DomainDocker) error {
	d.Mode, d.Live, d.Status = ModeWebsite, false, ""
	if err := m.Store.SaveDomainDocker(d); err != nil {
		return err
	}
	// A database in the files: visitors may reach only public/ from the start,
	// and the data goes to MariaDB, which the website uses.
	o, move := m.sqliteProject(x, d)
	if move {
		if err := m.setWebDir(x.site, x.id, path.Join(o.Sub, laravel.PublicDir)); err != nil {
			return err
		}
	}
	m.SweepSecretsLogged(x.site.ID) // before visitors reach the directory
	if err := m.Apply(); err != nil {
		return err
	}
	if err := m.removeContainers(ctx, x, d, false); err != nil {
		return err
	}
	if err := m.openDockerData(ctx, x, d); err != nil {
		log.Printf("%s: datele containerelor: %v", x.host, err)
	}
	if !move {
		return nil
	}
	if err := m.StartLaravel(x.site.ID, x.host, "setup", o); err != nil {
		return fmt.Errorf("domeniul e acum doar website, dar mutarea datelor din %s în MariaDB nu a pornit: %w. Pornește-o din pagina Laravel a domeniului", o.Import, err)
	}
	return nil
}

// removeContainers removes what a domain runs; data also deletes its volumes
// and images.
func (m *Manager) removeContainers(ctx context.Context, x *dockerDomain, d *store.DomainDocker, data bool) error {
	if d.Build == "" {
		return nil
	}
	if err := m.Services.Ensure(ctx, "apps", 90*time.Second); err != nil {
		return err
	}
	key := dockerKey(x.site, d.HostID)
	if d.Build != "compose" {
		err := m.Apps.Remove(ctx, key)
		if data && err == nil {
			if err := m.Apps.RemoveImage(ctx, key+":git"); err != nil {
				log.Printf("%s: imaginea Docker: %v", x.host, err)
			}
		}
		return err
	}
	args := []string{"down", "--remove-orphans"}
	if data {
		args = append(args, "--volumes", "--rmi", "local")
	}
	return m.composeDomain(ctx, x, d, args...)
}

// composeDomain runs docker compose on a domain's project, with the files it
// was started from when they still can be used.
func (m *Manager) composeDomain(ctx context.Context, x *dockerDomain, d *store.DomainDocker, args ...string) error {
	dir, files := m.GitWork, []string(nil)
	if p, err := m.projectDir(x, d.Dir); err == nil {
		if kind, file := docker.DetectBuild(p); kind == "compose" {
			if _, err := docker.ParseCompose(p, file, m.secretsRoot(x.site)); err == nil {
				dir, files = p, []string{file, m.overrideFile(x, d)}
			}
		}
	}
	if files == nil && args[0] == "start" {
		return errors.New("fișierul compose lipsește sau nu e valid")
	}
	_, err := m.Compose.Run(ctx, dir, dockerKey(x.site, d.HostID), files, args...)
	return err
}

func (m *Manager) overrideFile(x *dockerDomain, d *store.DomainDocker) string {
	return filepath.Join(m.GitWork, dockerKey(x.site, d.HostID)+".override.yml")
}

// dropDomainDocker forgets a domain that is being deleted, with its data.
func (m *Manager) dropDomainDocker(ctx context.Context, x *dockerDomain) error {
	d, err := m.Store.DomainDocker(x.site.ID, x.id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	unlock, err := m.lockDocker(x.site.ID, x.id)
	if err != nil {
		return err
	}
	defer unlock()
	if err := m.removeContainers(ctx, x, d, true); err != nil {
		return fmt.Errorf("oprire Docker %s: %w", x.host, err)
	}
	_ = os.Remove(m.overrideFile(x, d))
	return m.Store.DeleteDomainDocker(x.site.ID, x.id)
}

// DockerAction runs start, stop, restart or deploy on a domain's containers.
func (m *Manager) DockerAction(ctx context.Context, siteID, hostID int64, action string) error {
	if m.Apps == nil {
		return ErrNoApps
	}
	x, err := m.dockerDomain(siteID, hostID)
	if err != nil {
		return err
	}
	unlock, err := m.lockDocker(siteID, hostID)
	if err != nil {
		return err
	}
	defer unlock()
	d, err := m.Store.DomainDocker(siteID, hostID)
	if err != nil {
		return err
	}
	if d.Mode == ModeWebsite {
		return fmt.Errorf("%s nu folosește Docker", x.host)
	}
	switch action {
	case "deploy":
		return m.startDomain(ctx, x, d)
	case "start", "stop", "restart":
		if !d.Live {
			return errors.New("proiectul Docker nu a pornit încă: apasă „Construiește din nou”")
		}
		if action != "stop" && x.stopped {
			return fmt.Errorf("%s e oprit: pornește-l mai întâi", x.host)
		}
		return m.runContainers(ctx, x, d, action)
	}
	return errors.New("acțiune necunoscută")
}

func (m *Manager) runContainers(ctx context.Context, x *dockerDomain, d *store.DomainDocker, action string) error {
	if action != "stop" {
		if err := m.Services.Ensure(ctx, "apps", 90*time.Second); err != nil {
			return err
		}
	}
	if d.Build == "compose" {
		return m.composeDomain(ctx, x, d, action)
	}
	name := dockerKey(x.site, d.HostID)
	switch action {
	case "start":
		return m.Apps.Start(ctx, name)
	case "restart":
		return m.Apps.Restart(ctx, name)
	}
	return m.Apps.Stop(ctx, name)
}

// followDomains stops the containers of stopped domains and starts the
// others. What fails is logged: the domain itself has already changed.
func (m *Manager) followDomains(ctx context.Context, siteID int64) {
	m.eachLive(siteID, func(x *dockerDomain, d *store.DomainDocker) error {
		action := "start"
		if x.stopped {
			action = "stop"
		}
		return m.runContainers(ctx, x, d, action)
	})
}

// restartDomains restarts the containers of one running domain, or of all
// (hostID < 0).
func (m *Manager) restartDomains(ctx context.Context, siteID, hostID int64) error {
	return m.eachLive(siteID, func(x *dockerDomain, d *store.DomainDocker) error {
		if x.stopped || hostID >= 0 && hostID != x.id {
			return nil
		}
		return m.runContainers(ctx, x, d, "restart")
	})
}

func (m *Manager) eachLive(siteID int64, do func(*dockerDomain, *store.DomainDocker) error) error {
	rows, err := m.Store.DomainDockers(siteID)
	if err != nil || len(rows) == 0 || m.Apps == nil {
		return err
	}
	var errs []error
	for i := range rows {
		if !rows[i].Live {
			continue
		}
		x, err := m.dockerDomain(siteID, rows[i].HostID)
		if err == nil {
			err = do(x, &rows[i])
		}
		if err != nil {
			log.Printf("docker site %d/%d: %v", siteID, rows[i].HostID, err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// startDomain builds and starts a domain's project from the files it has now
// and records the result. The caller holds its lock.
func (m *Manager) startDomain(ctx context.Context, x *dockerDomain, d *store.DomainDocker) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	d.Status, d.At = "building", time.Now()
	if err := m.Store.SaveDomainDocker(d); err != nil {
		return err
	}
	first := !d.Live
	err := m.buildDomain(ctx, x, d)
	if err != nil {
		if first && d.Build != "" { // nobody is sent there: it would only fail again and again
			if serr := m.runContainers(ctx, x, d, "stop"); serr != nil {
				log.Printf("%s: oprire Docker: %v", x.host, serr)
			}
		}
		d.Status = err.Error()
		if r := []rune(d.Status); len(r) > 3000 {
			d.Status = "…" + string(r[len(r)-3000:])
		}
		return errors.Join(err, m.Store.SaveDomainDocker(d))
	}
	d.Live, d.Status, d.At = true, "ok", time.Now()
	if err := m.Store.SaveDomainDocker(d); err != nil {
		return err
	}
	if err := m.Apply(); err != nil {
		return err
	}
	// Nothing of the directory is public now. The project gets its .env back
	// as a file: an image is built without links.
	if d.Mode == ModeDocker && m.returnSecrets(x) {
		if err := m.buildDomain(ctx, x, d); err != nil {
			return err
		}
	}
	if x, err := m.dockerDomain(d.SiteID, d.HostID); err == nil && x.stopped {
		return m.runContainers(ctx, x, d, "stop")
	}
	return nil
}

// DockerInterrupted marks the builds that the last stop of the panel cut
// short. Run at start-up.
func (m *Manager) DockerInterrupted() {
	rows, _ := m.Store.DomainDockers(0)
	for i := range rows {
		if d := &rows[i]; d.Status == "building" {
			d.Status = "construirea s-a întrerupt când s-a repornit panelul: apasă „Construiește din nou”"
			if err := m.Store.SaveDomainDocker(d); err != nil {
				log.Printf("docker site %d/%d: %v", d.SiteID, d.HostID, err)
			}
		}
	}
}

// returnSecrets puts the secrets moved out of a domain's directory back.
func (m *Manager) returnSecrets(x *dockerDomain) bool {
	mu, _ := sweepLocks.LoadOrStore(x.site.ID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	list, err := m.Store.SiteSecrets(x.site.ID)
	if err != nil || len(list) == 0 {
		return false
	}
	fm, err := files.Open(m.OLS.SiteRoot(x.site.Domain))
	if err != nil {
		return false
	}
	defer fm.Close()
	prefix, _ := inPublic(x.docRoot)
	any := false
	for _, s := range list {
		if s.Public || !strings.HasPrefix(s.Path, prefix) {
			continue
		}
		if err := fm.Unmove(s.Path); err != nil {
			log.Printf("%s: %s: %v", x.host, s.Path, err)
			continue
		}
		any = true
		if err := m.Store.DeleteSiteSecret(x.site.ID, s.Path); err != nil {
			log.Printf("%s: %s: %v", x.host, s.Path, err)
		}
	}
	return any
}

// notServed are the directories (relative to public_html, with a slash) that
// only Docker reads: their secrets can stay where they are.
func (m *Manager) notServed(site *store.Site) []string {
	rows, _ := m.Store.DomainDockers(site.ID)
	var out []string
	for i := range rows {
		if !rows[i].Whole() {
			continue
		}
		if x, err := m.dockerDomain(site.ID, rows[i].HostID); err == nil {
			if rel, _ := inPublic(x.docRoot); rel != "" {
				out = append(out, rel)
			}
		}
	}
	return out
}

func (m *Manager) usesDocker(siteID int64) bool {
	rows, _ := m.Store.DomainDockers(siteID)
	return slices.ContainsFunc(rows, func(d store.DomainDocker) bool { return d.Mode != ModeWebsite })
}

// buildDomain builds the images and replaces the containers. d gets what was
// started.
func (m *Manager) buildDomain(ctx context.Context, x *dockerDomain, d *store.DomainDocker) error {
	dir, err := m.projectDir(x, d.Dir)
	if err != nil {
		return err
	}
	if err := m.Services.Ensure(ctx, "apps", 90*time.Second); err != nil {
		return err
	}
	kind, file := docker.DetectBuild(dir)
	var run func(*handover) error
	var data []string // directories that the containers write
	next := *d
	switch kind {
	case "compose":
		run, data, err = m.prepareCompose(ctx, x, &next, dir, file)
	case "dockerfile":
		run, data, err = m.prepareImage(ctx, x, &next, dir)
	default:
		return fmt.Errorf("în %s nu există %s sau Dockerfile", path.Join(x.docRoot, d.Dir), strings.Join(docker.ComposeFiles, ", "))
	}
	if err != nil {
		return err
	}
	if d.Build != "" && d.Build != next.Build { // the same port
		if err := m.removeContainers(ctx, x, d, false); err != nil {
			return err
		}
	}
	d.Build, d.RunService, d.RunPort, d.Private = next.Build, next.RunService, next.RunPort, next.Private
	name := dockerContainer(x.site, d)
	start := func(all bool) error {
		h, err := m.handOver(x.site, data, all)
		if err != nil {
			return err
		}
		if err := run(h); err != nil {
			h.restore()
			return err
		}
		h.done()
		return m.settled(ctx, name)
	}
	err = start(false)
	if err != nil && deniedRe.MatchString(err.Error()) && m.strangers(data) {
		// Files of the project that the program wants to be its own.
		log.Printf("%s: %v; datele proiectului trec la utilizatorul containerului", x.host, err)
		if err := m.runContainers(ctx, x, d, "stop"); err != nil {
			return err
		}
		return start(true)
	}
	return err
}

// deniedRe finds in the last lines of a container that it may not use a file.
var deniedRe = regexp.MustCompile(`(?i)permission denied|operation not permitted|not writable|\b(EACCES|EPERM)\b`)

// handover are directories with the data of containers, on their way from the
// panel's user to that of the containers, which only Docker can give them.
type handover struct {
	dirs map[string]string // new directory -> the one put aside ("" = none)
}

// handOver puts aside the directories in data that are not the containers' yet, so
// that Docker makes them again: the empty ones, or all of them. The website
// refuses names that start with .docker.
func (m *Manager) handOver(site *store.Site, data []string, all bool) (*handover, error) {
	h := &handover{dirs: map[string]string{}}
	pass := map[string]string{}
	for _, p := range data {
		if _, ok := h.dirs[p]; ok {
			continue
		}
		fi, err := os.Lstat(p)
		if os.IsNotExist(err) {
			h.dirs[p] = ""
			m.passTo(site, pass, filepath.Dir(p), "rwx")
			continue
		}
		if err != nil || !fi.IsDir() || m.theirs(fi) || !all && !placeholder(p) {
			continue
		}
		if err := readable(p); err != nil {
			h.restore()
			return nil, err
		}
		old := filepath.Join(filepath.Dir(p), fmt.Sprintf(".docker-%s-%d", filepath.Base(p), time.Now().UnixNano()))
		if err := os.Rename(p, old); err != nil {
			h.restore()
			return nil, err
		}
		h.dirs[p] = old
		m.passTo(site, pass, filepath.Dir(p), "rwx")
	}
	m.applyPass(pass)
	return h, nil
}

// restore undoes handOver.
func (h *handover) restore() {
	for p := range h.dirs {
		h.restoreOne(p)
	}
}

func (h *handover) restoreOne(p string) {
	old := h.dirs[p]
	delete(h.dirs, p)
	if old == "" {
		return
	}
	if err := os.RemoveAll(p); err != nil { // Docker's: move it out of the way
		if err := os.Rename(p, old+"-nou"); err != nil {
			log.Printf("%s: %v (fișierele sunt în %s)", p, err, old)
			return
		}
	}
	if err := os.Rename(old, p); err != nil {
		log.Printf("%s: %v (fișierele sunt în %s)", p, err, old)
	}
}

func (h *handover) done() {
	for _, old := range h.dirs {
		if old != "" {
			if err := os.RemoveAll(old); err != nil {
				log.Printf("%s: %v", old, err)
			}
		}
	}
}

// strangers reports whether some of the data is not the containers' yet.
func (m *Manager) strangers(data []string) bool {
	return slices.ContainsFunc(data, func(p string) bool {
		fi, err := os.Lstat(p)
		return err == nil && fi.IsDir() && !m.theirs(fi)
	})
}

// theirs reports whether a file belongs to the containers: to the user of the
// rootless Docker, which is root in them, or to one of its subordinate ids.
// Anyone else's, such as root's after a copy made on the server, is a
// stranger's in them: even their root may not change its owner.
func (m *Manager) theirs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || m.AppsUser == "" {
		return ok && int(st.Uid) != os.Getuid()
	}
	u, err := user.Lookup(m.AppsUser)
	if err != nil {
		return false
	}
	return idOf(st.Uid, u.Uid, "/etc/subuid", u.Username) && idOf(st.Gid, u.Gid, "/etc/subgid", u.Username)
}

func idOf(id uint32, own, file, name string) bool {
	if strconv.FormatUint(uint64(id), 10) == own {
		return true
	}
	b, _ := os.ReadFile(file)
	return inSubIDs(string(b), name, id)
}

// inSubIDs looks for id in the lines "name:first:count" of a user.
func inSubIDs(list, name string, id uint32) bool {
	for _, l := range strings.Split(list, "\n") {
		f := strings.Split(strings.TrimSpace(l), ":")
		if len(f) != 3 || f[0] != name {
			continue
		}
		first, err1 := strconv.ParseUint(f[1], 10, 32)
		n, err2 := strconv.ParseUint(f[2], 10, 33)
		if err1 == nil && err2 == nil && uint64(id) >= first && uint64(id) < first+n {
			return true
		}
	}
	return false
}

// readable returns an error, with what the administrator can do, when the
// panel may not read all the files of a directory that it has to copy.
func readable(dir string) error {
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		f, err := os.Open(p)
		if err == nil {
			f.Close()
		}
		return err
	})
	if err == nil {
		return nil
	}
	return fmt.Errorf("folderul de date are alt proprietar și panelul nu îi poate citi fișierele (%v). Rulează o dată pe server: sudo chown -R hpanel: %s && sudo chmod -R u+rwX %s, apoi „Construiește din nou”", err, dir, dir)
}

// placeholder reports whether a directory has no files but those that keep
// its place in Git.
func placeholder(dir string) bool {
	ents, err := os.ReadDir(dir)
	return err == nil && !slices.ContainsFunc(ents, func(e os.DirEntry) bool { return !keepsPlace(e.Name()) })
}

func keepsPlace(name string) bool {
	return name == ".gitkeep" || name == ".gitignore" || name == ".keep"
}

// settled waits to see that a new container keeps running.
func (m *Manager) settled(ctx context.Context, name string) error {
	for end := time.Now().Add(DockerSettle); ; {
		st, err := m.Apps.Inspect(ctx, name)
		if err != nil {
			return err
		}
		if st.Exists && (st.Status == "exited" || st.Status == "restarting" || st.Status == "dead") {
			out, _ := m.Apps.Logs(ctx, name, 20)
			return fmt.Errorf("containerul s-a oprit imediat după pornire (%s):\n%s", st.Status, strings.TrimSpace(out))
		}
		if !time.Now().Before(end) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(DockerSettle, 500*time.Millisecond)):
		}
	}
}

func (m *Manager) prepareCompose(ctx context.Context, x *dockerDomain, d *store.DomainDocker, dir, file string) (func(*handover) error, []string, error) {
	if m.Compose == nil {
		return nil, nil, errors.New("docker compose nu e instalat pe server")
	}
	p, err := docker.ParseCompose(dir, file, m.secretsRoot(x.site))
	if err != nil {
		return nil, nil, err
	}
	web, port, err := p.WebService(d.Service)
	if err != nil {
		return nil, nil, err
	}
	if d.Port > 0 {
		port = d.Port
	}
	if port == 0 {
		return nil, nil, fmt.Errorf("nu știu pe ce port ascultă serviciul %s: adaugă ports/expose în compose sau completează portul", web)
	}
	project := dockerKey(x.site, d.HostID)
	p.NoCPULimit = m.noCPULimit(ctx, p)
	over := append(p.Override(web, d.HostPort, port), p.OwnNames(project)...)
	if err := os.WriteFile(m.overrideFile(x, d), over, 0o600); err != nil {
		return nil, nil, err
	}
	binds := p.Binds()
	docker.OpenProject(dir)
	m.grantBinds(x.site, dir, binds)
	d.Build, d.RunService, d.RunPort, d.Private = "compose", web, port, strings.Join(binds, "\n")
	compose := []string{file, m.overrideFile(x, d)}
	// Built first: the old containers answer until the new images are ready.
	if _, err := m.Compose.Run(ctx, dir, project, compose, "build"); err != nil {
		return nil, nil, err
	}
	var data []string
	for _, b := range p.WriteBinds() {
		data = append(data, filepath.Join(dir, b))
	}
	return func(h *handover) error {
		// A file that a deploy replaced is mounted again only in a new container.
		if len(h.dirs) == 0 {
			_, err := m.Compose.Run(ctx, dir, project, compose, "up", "-d", "--force-recreate", "--remove-orphans")
			return err
		}
		if _, err := m.Compose.Run(ctx, dir, project, compose, "up", "--no-start", "--force-recreate", "--remove-orphans"); err != nil {
			return err
		}
		out, err := m.Compose.Run(ctx, dir, project, compose, "ps", "--all", "--quiet")
		if err != nil {
			return err
		}
		left := maps.Clone(h.dirs)
		for _, id := range strings.Fields(out) {
			if !containerIDRe.MatchString(id) {
				continue
			}
			if err := m.own(ctx, x, id, left); err != nil {
				return err
			}
		}
		for p, old := range left {
			if old != "" { // no container took it
				h.restoreOne(p)
			}
		}
		_, err = m.Compose.Run(ctx, dir, project, compose, "up", "-d", "--remove-orphans")
		return err
	}, data, nil
}

func (m *Manager) prepareImage(ctx context.Context, x *dockerDomain, d *store.DomainDocker, dir string) (func(*handover) error, []string, error) {
	port := d.Port
	if port == 0 {
		port = docker.DockerfilePort(dir)
	}
	if port == 0 {
		return nil, nil, errors.New("Dockerfile nu are EXPOSE: completează portul containerului")
	}
	env, err := ParseEnv(d.Env)
	if err != nil {
		return nil, nil, err
	}
	name := dockerKey(x.site, d.HostID)
	spec := docker.Spec{
		Name: name, Image: name + ":git", Env: env, ContainerPort: port, HostPort: d.HostPort, NetworkMode: m.AppsNetwork,
		Labels: map[string]string{"hpanel.site": x.site.Domain}, MemoryBytes: 1 << 30, PidsLimit: 512,
	}
	var dirs []string
	if d.MountPath != "" {
		data := path.Join("data", x.host)
		fm, err := files.Open(m.OLS.SiteRoot(x.site.Domain))
		if err != nil {
			return nil, nil, err
		}
		err = fm.Mkdir("data")
		fm.Close()
		if err != nil {
			return nil, nil, err
		}
		if real, err := filepath.EvalSymlinks(filepath.Join(m.OLS.SiteRoot(x.site.Domain), "data")); err == nil {
			p := filepath.Join(real, x.host)
			if fi, err := os.Lstat(p); err == nil && !m.theirs(fi) {
				m.grantApps(p)
			}
			pass := map[string]string{}
			m.passTo(x.site, pass, real, "x")
			m.applyPass(pass)
			dirs = append(dirs, p)
		}
		root := m.OLS.SiteRoot(x.site.Domain)
		if m.HostSites != "" {
			root = filepath.Join(m.HostSites, x.site.Domain)
		}
		spec.Binds = []string{filepath.Join(root, data) + ":" + d.MountPath}
	}
	tar := docker.TarDir(dir)
	defer tar.Close()
	if err := m.Apps.Build(ctx, tar, spec.Image); err != nil {
		return nil, nil, err
	}
	d.Build, d.RunService, d.RunPort, d.Private = "dockerfile", "", port, ""
	return func(h *handover) error {
		if err := m.Apps.Remove(ctx, name); err != nil {
			return err
		}
		if _, err := m.Apps.Create(ctx, spec); err != nil {
			return err
		}
		left := map[string]string{}
		for _, old := range h.dirs { // at most one, maybe by another path for Docker
			src, _, _ := strings.Cut(spec.Binds[0], ":")
			left[src] = old
		}
		if err := m.own(ctx, x, name, left); err != nil {
			return err
		}
		if len(left) > 0 {
			h.restore()
		}
		return m.Apps.Start(ctx, name)
	}, dirs, nil
}

// noCPULimit reports whether a project asks for processor limits that the
// Docker of this server can't apply.
func (m *Manager) noCPULimit(ctx context.Context, p *docker.ComposeProject) bool {
	if !p.LimitsCPU() {
		return false
	}
	ok, err := m.Apps.CPULimits(ctx)
	return err == nil && !ok
}

// grantBinds lets the containers use what they mount from the project. A
// directory that does not exist is left for Docker to make, so that it
// belongs to the containers: databases insist on owning theirs.
func (m *Manager) grantBinds(site *store.Site, dir string, binds []string) {
	if m.AppsUser == "" {
		return
	}
	if err := m.preparePrivate(site); err != nil {
		log.Printf("%s: private_html: %v", site.Domain, err)
	}
	pass := map[string]string{}
	for _, b := range binds {
		p := filepath.Join(dir, b)
		if _, err := os.Stat(p); err == nil {
			m.passTo(site, pass, filepath.Dir(p), "x")
			m.grantApps(p)
			continue
		}
		parent := filepath.Dir(p)
		if err := os.MkdirAll(parent, 0o775); err != nil {
			log.Printf("%s: %v", parent, err)
			continue
		}
		m.passTo(site, pass, parent, "rwx")
	}
	m.applyPass(pass)
}

var containerIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// own gives the directories of dirs to a container that was just created. When
// that fails but no file would be lost, the container may work anyway.
func (m *Manager) own(ctx context.Context, x *dockerDomain, name string, dirs map[string]string) error {
	if len(dirs) == 0 {
		return nil
	}
	given, err := m.Apps.Own(ctx, name, dirs)
	for _, p := range given { // the first container that has it decides
		delete(dirs, p)
	}
	if err == nil {
		return nil
	}
	for _, old := range dirs {
		if old != "" && !placeholder(old) {
			return err
		}
	}
	log.Printf("%s: proprietarul datelor: %v", x.host, err)
	return nil
}

// passTo notes in pass the rights that the Docker user needs to reach dir, in
// a site: to go through the directories above it, and perm in dir itself.
func (m *Manager) passTo(site *store.Site, pass map[string]string, dir, perm string) {
	root, err := filepath.EvalSymlinks(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return
	}
	for p := dir; strings.HasPrefix(p, root+"/"); p, perm = filepath.Dir(p), "x" {
		if pass[p] != "rwx" {
			pass[p] = perm
		}
	}
}

func (m *Manager) applyPass(pass map[string]string) {
	if m.AppsUser == "" {
		return
	}
	for p, perm := range pass {
		if out, err := exec.Command("setfacl", "-m", "u:"+m.AppsUser+":"+perm, p).CombinedOutput(); err != nil {
			log.Printf("setfacl %s: %v %s", p, err, out)
		}
	}
}

// DockerLogs are the last lines of a domain's containers.
func (m *Manager) DockerLogs(ctx context.Context, site *store.Site, d *store.DomainDocker, lines int) (string, error) {
	if m.Apps == nil || d.Mode == ModeWebsite || d.Build == "" {
		return "", nil
	}
	if d.Build == "compose" && m.Compose != nil {
		return m.Compose.Run(ctx, m.GitWork, dockerKey(site, d.HostID), nil, "logs", "--no-color", "--tail", strconv.Itoa(lines))
	}
	return m.Apps.Logs(ctx, dockerContainer(site, d), lines)
}

// withDocker changes a domain's vhost to send visitors to its containers.
func (m *Manager) withDocker(o ols.Site, rows []store.DomainDocker, hostID int64, docRoot string) ols.Site {
	i := slices.IndexFunc(rows, func(d store.DomainDocker) bool { return d.HostID == hostID })
	if i < 0 || !rows[i].Live || rows[i].Mode == ModeWebsite {
		return o
	}
	d := &rows[i]
	port := d.HostPort
	if m.AppsNetwork != "" && d.Build != "compose" {
		port = d.RunPort
	}
	up := "127.0.0.1:" + strconv.Itoa(port)
	if d.Mode == ModeDocker {
		o.Kind, o.Upstream, o.DocRoot, o.NoHtaccess = "docker", up, docRoot, true
		o.PHPBinary, o.PHPIniDir, o.PHPIniHash, o.DisableFunctions, o.Cache = "", "", "", "", ols.Cache{}
		o.DenyDirs, o.DenyPaths = nil, nil
		return o
	}
	o.MountPath, o.MountUpstream = d.Path, up
	// The project's own directory, or what its containers keep in it, is not
	// part of the website.
	hide := []string{d.Dir}
	if d.Dir == "" {
		hide = strings.Split(d.Private, "\n")
	}
	web := cmp.Or(o.DocRoot, files.PublicDir)
	for _, h := range hide {
		if rel, ok := strings.CutPrefix(path.Join(docRoot, h), web+"/"); h != "" && ok {
			o.DenyDirs = append(slices.Clone(o.DenyDirs), rel)
		}
	}
	return o
}

// dockerKept are the paths in the target of a Git deploy that the containers
// write to and the new files do not bring: their data would be lost. Paths
// are relative to the target.
func (m *Manager) dockerKept(site *store.Site, fm *files.FM, target, stage string) ([]string, error) {
	dir := ""
	if site.Kind != "docker" || site.AppSource != "git" {
		d := m.dockerTarget(site, target)
		if d == nil {
			return nil, nil
		}
		dir = d.Dir
	}
	root := m.OLS.SiteRoot(site.Domain)
	var all []string
	for _, base := range []string{target, stage} {
		binds, err := docker.ReadBinds(filepath.Join(root, base, dir))
		if err != nil && base == target {
			return nil, err
		}
		for _, b := range binds {
			all = append(all, path.Join(dir, b))
		}
	}
	all = append(all, path.Join(dir, ".env"))
	slices.Sort(all)
	var out []string
	for _, p := range slices.Compact(all) {
		if _, err := fm.Stat(target + "/" + p); err != nil && !errors.Is(err, os.ErrPermission) {
			continue
		}
		if slices.ContainsFunc(out, func(q string) bool { return inside(p, q) }) {
			continue
		}
		// What is the containers' own stays theirs, whatever the repository has.
		fi, err := os.Lstat(filepath.Join(root, target, p))
		if (err != nil || !m.theirs(fi)) && brings(fm, stage+"/"+p) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// brings reports whether the new files have p: a directory that only holds
// its place (.gitkeep) does not count.
func brings(fm *files.FM, p string) bool {
	fi, err := fm.Stat(p)
	if err != nil {
		return false
	}
	if !fi.IsDir() {
		return true
	}
	ents, err := fm.ReadDir(p)
	return err != nil || slices.ContainsFunc(ents, func(e os.FileInfo) bool {
		return !keepsPlace(e.Name())
	})
}

// dockerTarget is the domain that runs a Docker project from target.
func (m *Manager) dockerTarget(site *store.Site, target string) *store.DomainDocker {
	rows, _ := m.Store.DomainDockers(site.ID)
	for i := range rows {
		if rows[i].Mode == ModeWebsite {
			continue
		}
		if x, err := m.dockerDomain(site.ID, rows[i].HostID); err == nil && x.docRoot == target {
			return &rows[i]
		}
	}
	return nil
}

// replaceTree replaces the content of target with that of stage, except the
// kept paths (relative to both) and the names in keep, at the top. Entries for
// which stays returns true are replaced only by one of the same name.
func replaceTree(fm *files.FM, stage, target, rel string, kept []string, keep map[string]bool, stays func(rel string) bool) error {
	isKept := func(p string) bool { return slices.Contains(kept, p) }
	holds := func(p string) bool {
		return slices.ContainsFunc(kept, func(k string) bool { return strings.HasPrefix(k, p+"/") })
	}
	cur, err := fm.ReadDir(path.Join(target, rel))
	if err != nil {
		return err
	}
	have := map[string]os.FileInfo{}
	for _, e := range cur {
		p := path.Join(rel, e.Name())
		have[p] = e
		if isKept(p) || keep[p] || stays(p) {
			continue
		}
		if e.IsDir() && holds(p) {
			if fi, err := fm.Stat(path.Join(stage, p)); err == nil && fi.IsDir() {
				continue // merged below
			}
			// Gone from the repository: only the data stays.
			if err := emptyExcept(fm, target, p, kept); err != nil {
				return err
			}
			continue
		}
		if err := fm.Remove(path.Join(target, p)); err != nil {
			return err
		}
	}
	ents, err := fm.ReadDir(path.Join(stage, rel))
	if err != nil {
		return err
	}
	for _, e := range ents {
		p := path.Join(rel, e.Name())
		old := have[p]
		if isKept(p) || keep[p] && old != nil {
			continue
		}
		if old != nil && old.IsDir() && e.IsDir() && holds(p) {
			if err := replaceTree(fm, stage, target, p, kept, nil, func(string) bool { return false }); err != nil {
				return err
			}
			continue
		}
		if err := fm.Rename(path.Join(stage, p), path.Join(target, p)); err != nil {
			return err
		}
	}
	return nil
}

func emptyExcept(fm *files.FM, target, rel string, kept []string) error {
	ents, err := fm.ReadDir(path.Join(target, rel))
	if err != nil {
		return err
	}
	for _, e := range ents {
		p := path.Join(rel, e.Name())
		switch {
		case slices.Contains(kept, p):
		case slices.ContainsFunc(kept, func(k string) bool { return strings.HasPrefix(k, p+"/") }):
			if err := emptyExcept(fm, target, p, kept); err != nil {
				return err
			}
		default:
			if err := fm.Remove(path.Join(target, p)); err != nil {
				return err
			}
		}
	}
	return nil
}
