package sites

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/opencloud"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// An OpenCloud site is a Docker site whose container the panel configures.
// Its status is "new" until the first installation succeeds: nothing is
// downloaded or started before somebody presses Install.
const (
	cmsOpenCloud = "opencloud"
	cloudNew     = "new"
	cloudDir     = "opencloud" // config/ and data/, in the site's directory
)

// CloudState is what the panel keeps about an OpenCloud site.
type CloudState struct {
	Domain string           `json:"domain"`
	Config opencloud.Config `json:"config"`
	// Paused: stopped for a backup; started again also if the panel restarts.
	Paused bool `json:"paused,omitempty"`
	// Version that answered last.
	Version string    `json:"version,omitempty"`
	Purged  string    `json:"purged,omitempty"` // day of the last trash cleaning
	Run     *CloudRun `json:"run,omitempty"`
}

// CloudRun is the last operation, for the page.
type CloudRun struct {
	Op       string    `json:"op"`
	Running  bool      `json:"running"`
	Step     string    `json:"step"`
	Started  time.Time `json:"started"`
	Ended    time.Time `json:"ended"`
	Error    string    `json:"error,omitempty"`
	Output   string    `json:"output,omitempty"`
	Warnings []string  `json:"warnings,omitempty"`
}

var cloudTitles = map[string]string{"install": "Instalarea OpenCloud", "save": "Aplicarea setărilor", "update": "Actualizarea OpenCloud",
	"password": "Schimbarea parolei", "restore": "Restaurarea"}

// Title names the operation in messages.
func (r *CloudRun) Title() string { return cloudTitles[r.Op] }

var (
	cloudRuns sync.Map   // site id -> true while an operation runs
	cloudMu   sync.Mutex // reading and writing the states
)

func cloudKey(id int64) string { return fmt.Sprintf("opencloud:%d", id) }

// IsCloud reports whether the site is an OpenCloud.
func IsCloud(s *store.Site) bool { return s.Kind == "docker" && s.CMS == cmsOpenCloud }

// CloudInstalled: the installation succeeded once.
func CloudInstalled(s *store.Site) bool { return IsCloud(s) && s.CMSStatus != cloudNew }

func (m *Manager) readCloud(site *store.Site) CloudState {
	st := CloudState{Domain: site.Domain, Config: opencloud.Defaults()}
	raw := st
	// Another site may have had this number.
	if json.Unmarshal([]byte(m.Store.Setting(cloudKey(site.ID))), &raw) == nil && raw.Domain == site.Domain {
		st = raw
	}
	return st
}

// Cloud returns the state of an OpenCloud site.
func (m *Manager) Cloud(site *store.Site) CloudState {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	st := m.readCloud(site)
	if _, on := cloudRuns.Load(site.ID); st.Run != nil && st.Run.Running && !on {
		st.Run.Running = false
		st.Run.Error = "operația a fost întreruptă de repornirea panoului (pasul: " + st.Run.Step + "). Pornește-o din nou."
	}
	return st
}

func (m *Manager) changeCloud(site *store.Site, change func(*CloudState)) error {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	st := m.readCloud(site)
	change(&st)
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return m.Store.SetSetting(cloudKey(site.ID), string(b))
}

// cloudSpec is the container of an OpenCloud site. Root in it is the
// unprivileged hpapps user outside, the only one that may write the
// directories it mounts.
func (m *Manager) cloudSpec(site *store.Site, c opencloud.Config) docker.Spec {
	s := m.cloudTool(site, c, "")
	s.Name = containerName(site)
	s.Env = c.Env(site.Domain)
	s.Cmd = []string{"-c", "umask 077; [ -f /etc/opencloud/opencloud.yaml ] || opencloud init --quiet || exit 1; exec opencloud server"}
	s.ContainerPort, s.HostPort, s.NetworkMode = opencloud.Port, site.HostPort, m.AppsNetwork
	s.Labels = map[string]string{"hpanel.site": site.Domain}
	if s.NetworkMode == "" {
		// OpenCloud asks its own public address for the login keys. From here
		// that can fail (NAT, a DNS record not seen yet), so it gets the
		// server's own address.
		if ip := localIP(); ip != "" {
			s.ExtraHosts = []string{site.Domain + ":" + ip}
		}
	}
	return s
}

// cloudTool is a container for one command on the files of an OpenCloud.
func (m *Manager) cloudTool(site *store.Site, c opencloud.Config, script string) docker.Spec {
	root := m.appsRoot(site)
	return docker.Spec{
		Name: containerName(site) + "-op", Image: c.Image(), User: "0:0",
		Entrypoint: []string{"/bin/sh"}, Cmd: []string{"-c", script},
		Env: []string{"OC_INSECURE=false"},
		Binds: []string{filepath.Join(root, cloudDir, "config") + ":/etc/opencloud",
			filepath.Join(root, cloudDir, "data") + ":/var/lib/opencloud"},
		DropCaps: true, CapAdd: []string{"DAC_OVERRIDE", "FOWNER"},
		MemoryBytes: int64(c.MemoryGB) << 30, PidsLimit: 2048,
	}
}

// loopback: a host name, or a URL, that a container can't use to reach the server.
func loopback(host string) bool {
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// localIP is this server's address on the network ("" = none).
func localIP() string {
	c, err := net.Dial("udp", "192.0.2.1:9") // sends nothing
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

// startCloud makes the container again from the settings and waits until
// OpenCloud answers. The image is only downloaded when it is missing.
func (m *Manager) startCloud(ctx context.Context, site *store.Site, c opencloud.Config, step func(string)) error {
	spec := m.cloudSpec(site, c)
	if err := m.Apps.Remove(ctx, spec.Name); err != nil {
		return err
	}
	_, err := m.Apps.Create(ctx, spec)
	if errors.Is(err, docker.ErrNoImage) {
		step("Se descarcă " + c.Image())
		if err = m.Apps.Pull(ctx, c.Image()); err == nil {
			_, err = m.Apps.Create(ctx, spec)
		}
	}
	if err != nil {
		return err
	}
	step("OpenCloud pornește")
	if err := m.Apps.Start(ctx, spec.Name); err != nil {
		return err
	}
	ready := m.CloudReady
	if ready == nil {
		ready = cloudReady
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		if v, ok := ready(ctx, m.upstream(site)); ok {
			return m.changeCloud(site, func(s *CloudState) { s.Version = v })
		}
		st, err := m.Apps.Inspect(ctx, spec.Name)
		if err != nil {
			return err
		}
		if st.Restarts >= 2 || st.Status == "exited" || st.Status == "dead" {
			return errors.New("OpenCloud se oprește singur la pornire. " + m.cloudWhy(ctx, spec.Name))
		}
		if time.Now().After(deadline) {
			return errors.New("OpenCloud nu a răspuns în 3 minute. " + m.cloudWhy(ctx, spec.Name))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func cloudReady(ctx context.Context, addr string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/status.php", nil)
	if err != nil {
		return "", false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	var v struct {
		Installed      bool
		ProductVersion string `json:"productversion"`
	}
	err = json.NewDecoder(resp.Body).Decode(&v)
	return v.ProductVersion, err == nil && resp.StatusCode == http.StatusOK && v.Installed
}

// cloudWhy is what OpenCloud last complained about.
func (m *Manager) cloudWhy(ctx context.Context, name string) string {
	out, err := m.Apps.Logs(ctx, name, 200)
	if err != nil {
		return ""
	}
	var last []string
	for _, l := range strings.Split(out, "\n") {
		if _, rest, ok := strings.Cut(l, " "); ok { // after the time
			l = strings.TrimSpace(rest)
		}
		var j struct{ Level, Service, Error, Message string }
		if json.Unmarshal([]byte(l), &j) == nil && j.Level != "" {
			if j.Level != "error" && j.Level != "fatal" {
				continue
			}
			l = strings.Trim(j.Service+": "+j.Message+": "+j.Error, ": ")
		}
		if l != "" && !slices.Contains(last, l) {
			last = append(last, cut(l, 400))
		}
	}
	if len(last) == 0 {
		return ""
	}
	return "Ultimele mesaje: " + strings.Join(last[max(0, len(last)-4):], " | ")
}

// CloudOpts are the inputs of an operation.
type CloudOpts struct {
	Config   opencloud.Config // install, save
	Password string           // password
	Backup   string           // restore: a restore-... directory
}

type cloudJob struct {
	m        *Manager
	site     *store.Site
	old      opencloud.Config
	warnings []string
}

func (j *cloudJob) step(s string) {
	if err := j.m.changeCloud(j.site, func(c *CloudState) {
		if c.Run != nil {
			c.Run.Step = s
		}
	}); err != nil {
		log.Printf("opencloud %s: %v", j.site.Domain, err)
	}
}

// StartCloud runs an operation in the background; the page shows its state.
func (m *Manager) StartCloud(ctx context.Context, siteID int64, op string, o CloudOpts) error {
	if m.Apps == nil {
		return ErrNoApps
	}
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if !IsCloud(site) {
		return errors.New("site-ul nu e OpenCloud")
	}
	if op == "install" == CloudInstalled(site) {
		if op == "install" {
			return errors.New("OpenCloud e deja instalat")
		}
		return errors.New("instalează întâi OpenCloud")
	}
	if site.Stopped() {
		return errors.New("site-ul e oprit: pornește-l mai întâi")
	}
	j := &cloudJob{m: m, site: site, old: m.Cloud(site).Config}
	var work func(context.Context) error
	switch op {
	case "install", "save":
		c := o.Config
		if op == "save" {
			c.Storage, c.AdminPassword = j.old.Storage, ""
			// An older version may not be able to read the files of a newer one.
			if c.Image() != j.old.Image() {
				return errors.New("versiunea se schimbă din „Actualizează”")
			}
		} else if c.AdminPassword == "" {
			return errors.New("alege parola administratorului")
		}
		if err := c.Validate(); err != nil {
			return err
		}
		if m.AppsNetwork == "" && (c.SMTP.On && loopback(c.SMTP.Host) || c.Storage == opencloud.S3 && loopback(c.S3.Endpoint)) {
			return errors.New("localhost și 127.0.0.1 înseamnă chiar containerul OpenCloud: scrie numele serverului, de ex. " + cmp.Or(m.MailHost, "mail.exemplu.ro"))
		}
		if c.Storage == opencloud.S3 && (op == "install" || c.S3 != j.old.S3) {
			if err := opencloud.CheckS3(ctx, c.S3); err != nil {
				return err
			}
		}
		if c.SMTP.On && (op == "install" || c.SMTP != j.old.SMTP) {
			if err := opencloud.CheckSMTP(ctx, c.SMTP); err != nil {
				j.warnings = append(j.warnings, "notificările nu vor pleca până nu corectezi: "+err.Error())
			}
		}
		work = func(ctx context.Context) error { return j.save(ctx, c) }
		if op == "install" {
			work = func(ctx context.Context) error { return j.install(ctx, c) }
		}
	case "update":
		c := j.old
		c.Channel, c.Version = o.Config.Channel, o.Config.Version
		if err := c.Validate(); err != nil {
			return err
		}
		work = func(ctx context.Context) error { return j.update(ctx, c) }
	case "password":
		c := opencloud.Defaults()
		if c.AdminPassword = o.Password; c.AdminPassword == "" {
			return errors.New("scrie parola nouă")
		}
		if err := c.Validate(); err != nil {
			return err
		}
		work = func(ctx context.Context) error { return j.password(ctx, o.Password) }
	case "restore":
		if !slices.ContainsFunc(m.CloudBackups(site), func(b CloudBackup) bool { return b.Dir == o.Backup }) {
			return errors.New("copia aleasă nu mai există")
		}
		work = func(ctx context.Context) error { return j.restore(ctx, o.Backup) }
	default:
		return errors.New("operație necunoscută")
	}

	mu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return errors.New("un backup sau altă operație rulează deja pentru acest site")
	}
	run := &CloudRun{Op: op, Running: true, Step: "Pornire", Started: time.Now()}
	cloudRuns.Store(siteID, true)
	if err := m.changeCloud(site, func(c *CloudState) { c.Run = run }); err != nil {
		cloudRuns.Delete(siteID)
		mu.(*sync.Mutex).Unlock()
		return err
	}
	go func() {
		defer mu.(*sync.Mutex).Unlock()
		defer cloudRuns.Delete(siteID)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		err := m.Services.Ensure(ctx, "apps", 90*time.Second)
		if err == nil {
			err = work(ctx)
		}
		if err != nil {
			log.Printf("opencloud %s %s: %v", op, site.Domain, err)
		}
		if serr := m.changeCloud(site, func(c *CloudState) {
			if c.Run == nil {
				c.Run = run
			}
			c.Run.Running, c.Run.Ended, c.Run.Warnings = false, time.Now(), j.warnings
			if err != nil {
				c.Run.Error = err.Error()
			}
		}); serr != nil {
			log.Printf("opencloud %s: %v", site.Domain, serr)
		}
		if m.Notify == nil || op != "install" && op != "update" {
			return
		}
		if err != nil {
			m.Notify(run.Title()+" a eșuat: "+site.Domain, err.Error())
			return
		}
		m.Notify("OpenCloud e gata: "+site.Domain, "Adresa: https://"+site.Domain+"\nVersiunea: "+m.Cloud(site).Version+"\n")
	}()
	return nil
}

func (j *cloudJob) keep(c opencloud.Config) error {
	return j.m.changeCloud(j.site, func(s *CloudState) { s.Config = c })
}

func (j *cloudJob) install(ctx context.Context, c opencloud.Config) error {
	m, site := j.m, j.site
	if err := j.keep(c); err != nil { // a failed attempt keeps what was typed
		return err
	}
	if err := m.makeCloudDirs(site); err != nil {
		return err
	}
	j.step("Se descarcă " + c.Image())
	if err := m.Apps.Pull(ctx, c.Image()); err != nil {
		return err
	}
	// What an attempt that failed left behind: OpenCloud takes the password
	// and the storage only into empty directories.
	if _, err := m.Apps.RunOnce(ctx, m.cloudTool(site, c, "find /etc/opencloud /var/lib/opencloud -mindepth 1 -delete")); err != nil {
		return fmt.Errorf("pregătirea directoarelor: %w", err)
	}
	if err := m.startCloud(ctx, site, c, j.step); err != nil {
		_ = m.Apps.Remove(ctx, containerName(site))
		return err
	}
	c.AdminPassword = "" // it is in OpenCloud's database now
	if err := j.keep(c); err != nil {
		return err
	}
	if err := m.Store.SetSiteCMS(site.ID, cmsOpenCloud, "ok"); err != nil {
		return err
	}
	if !m.SiteHTTPS(site) {
		j.warnings = append(j.warnings, "domeniul nu are încă certificat SSL; fără HTTPS nu te poți autentifica în OpenCloud")
	}
	// Without the password in its environment.
	return m.startCloud(ctx, site, c, j.step)
}

// DraftCloud keeps settings that are not complete yet, before the installation.
func (m *Manager) DraftCloud(site *store.Site, c opencloud.Config) error {
	if CloudInstalled(site) {
		return errors.New("OpenCloud e deja instalat")
	}
	if _, busy := cloudRuns.Load(site.ID); busy {
		return errors.New("OpenCloud se instalează acum")
	}
	return m.changeCloud(site, func(s *CloudState) { s.Config = c })
}

// SiteHTTPS: the site's own domain answers with a certificate.
func (m *Manager) SiteHTTPS(site *store.Site) bool {
	return site.SSL || m.SharedCert(site.Domain) != ""
}

// save applies new settings. If OpenCloud doesn't start with them, the old
// ones come back.
func (j *cloudJob) save(ctx context.Context, c opencloud.Config) error {
	err := j.m.startCloud(ctx, j.site, c, j.step)
	if err == nil {
		return j.keep(c)
	}
	j.step("Se revine la setările dinainte")
	if back := j.m.startCloud(ctx, j.site, j.old, func(string) {}); back != nil {
		return fmt.Errorf("%w. Nici cu setările dinainte nu pornește: %v", err, back)
	}
	return fmt.Errorf("setările nu au fost schimbate, OpenCloud rulează cu cele dinainte. %w", err)
}

// cloudUpgrade adds the settings that a new version needs to opencloud.yaml.
const cloudUpgrade = `umask 077
cd /etc/opencloud
rm -f opencloud.config.patch
opencloud init --diff
if [ -s opencloud.config.patch ]; then patch opencloud.yaml < opencloud.config.patch; fi
rm -f opencloud.config.patch opencloud.yaml.tmp opencloud.yaml.orig opencloud.yaml.*.backup`

func (j *cloudJob) update(ctx context.Context, c opencloud.Config) error {
	m, name := j.m, containerName(j.site)
	before := m.Cloud(j.site).Version
	j.step("Se descarcă " + c.Image())
	if err := m.Apps.Pull(ctx, c.Image()); err != nil {
		return err
	}
	j.step("Se pregătește configurația")
	if err := m.Apps.Stop(ctx, name); err != nil && !errors.Is(err, docker.ErrNoSuchContainer) {
		return err
	}
	// From here on the new version may change the data: no way back.
	if err := j.keep(c); err != nil {
		return err
	}
	tool := m.cloudTool(j.site, c, "set -e\n"+cloudUpgrade)
	tool.Env = []string{fmt.Sprintf("OC_INSECURE=%t", c.Insecure)}
	if out, err := m.Apps.RunOnce(ctx, tool); err != nil {
		j.warnings = append(j.warnings, "opencloud.yaml nu a putut fi completat pentru versiunea nouă: "+cut(out, 500))
	}
	if err := m.startCloud(ctx, j.site, c, j.step); err != nil {
		return err
	}
	if v := m.Cloud(j.site).Version; v == before {
		j.warnings = append(j.warnings, "versiunea "+v+" era deja cea mai nouă din canalul ales")
	}
	return nil
}

// password sets the password of the "admin" user. The tool needs the user
// database for itself, so OpenCloud is stopped for a moment.
func (j *cloudJob) password(ctx context.Context, pw string) error {
	m, c, name := j.m, j.old, containerName(j.site)
	j.step("OpenCloud se oprește")
	if err := m.Apps.Stop(ctx, name); err != nil && !errors.Is(err, docker.ErrNoSuchContainer) {
		return err
	}
	j.step("Se schimbă parola")
	out, err := m.Apps.RunOnce(ctx, m.cloudTool(j.site, c, "exec opencloud idm resetpassword"),
		docker.Answer{Ask: "Enter new password:", Reply: pw}, docker.Answer{Ask: "Re-enter new password:", Reply: pw})
	if err == nil && !strings.Contains(out, "updated") || strings.Contains(out, "Failed") {
		err = errors.New("OpenCloud nu a confirmat schimbarea")
	}
	if serr := m.startCloud(ctx, j.site, c, j.step); serr != nil {
		return errors.Join(err, serr)
	}
	return err
}

// makeCloudDirs creates the directories that the container mounts. Only the
// container's user and the panel may use them: they hold everybody's files, so
// what the site's directory gives to the web server and to its user is taken off.
func (m *Manager) makeCloudDirs(site *store.Site) error {
	dir := filepath.Join(m.OLS.SiteRoot(site.Domain), cloudDir)
	acl := []string{"u::rwx", "g::---", "o::---", "m::rwx", "u:" + m.AppsUser + ":rwx", fmt.Sprintf("u:%d:rwx", os.Getuid())}
	for _, a := range slices.Clone(acl) {
		acl = append(acl, "d:"+a)
	}
	for _, d := range []string{dir, filepath.Join(dir, "config"), filepath.Join(dir, "data")} {
		if err := os.Mkdir(d, 0o770); os.IsExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if m.AppsUser == "" {
			continue
		}
		if out, err := exec.Command("setfacl", "--set", strings.Join(acl, ","), "--", d).CombinedOutput(); err != nil {
			return fmt.Errorf("setfacl %s: %v %s", d, err, out)
		}
	}
	return nil
}

// appsRoot is the site's directory as the Docker daemon sees it.
func (m *Manager) appsRoot(site *store.Site) string {
	if m.HostSites != "" {
		return filepath.Join(m.HostSites, site.Domain)
	}
	return m.OLS.SiteRoot(site.Domain)
}

// openCloudFiles lets the panel read what OpenCloud keeps for itself only
// (mode 0600). The panel's rights are already on the files; the mode hides them.
func (m *Manager) openCloudFiles(ctx context.Context, site *store.Site) error {
	_, err := m.Apps.RunOnce(ctx, m.cloudTool(site, m.Cloud(site).Config,
		"find /etc/opencloud /var/lib/opencloud -mindepth 1 ! -perm -060 -exec chmod g+rwX {} +"))
	return err
}

// pauseCloud prepares an OpenCloud for a backup. Its databases can only be
// copied while it is stopped. resume starts it again.
func (m *Manager) pauseCloud(ctx context.Context, site *store.Site) (resume func(), err error) {
	resume = func() {}
	if !CloudInstalled(site) || m.Apps == nil || site.Stopped() {
		return resume, nil
	}
	mu, _ := gitLocks.LoadOrStore(site.ID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	resume = mu.(*sync.Mutex).Unlock
	name := containerName(site)
	st, err := m.Apps.Inspect(ctx, name)
	if err != nil {
		return resume, err
	}
	if st.Exists && st.Status == "running" && !m.Cloud(site).Config.BackupLive {
		if err := m.changeCloud(site, func(c *CloudState) { c.Paused = true }); err != nil {
			return resume, err
		}
		resume = func() {
			defer mu.(*sync.Mutex).Unlock()
			m.resumeCloud(site)
		}
		if err := m.Apps.Stop(ctx, name); err != nil {
			return resume, err
		}
	}
	return resume, m.openCloudFiles(ctx, site)
}

func (m *Manager) resumeCloud(site *store.Site) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	now, err := m.Store.Site(site.ID)
	if err == nil && !now.Stopped() {
		if err = m.Services.Ensure(ctx, "apps", 90*time.Second); err == nil {
			err = m.Apps.Start(ctx, containerName(site))
		}
	}
	if err != nil {
		log.Printf("opencloud %s: %v", site.Domain, err)
		m.backupNotify("OpenCloud nu a repornit după backup: "+site.Domain, err.Error())
		return
	}
	if err := m.changeCloud(site, func(c *CloudState) { c.Paused = false }); err != nil {
		log.Printf("opencloud %s: %v", site.Domain, err)
	}
}

// CloudBackup is a restored copy that holds an OpenCloud.
type CloudBackup struct {
	Dir  string // restore-..., in the site's directory
	path string // of opencloud/ in it
}

// CloudBackups lists what "Restaurează" from the Backup page extracted.
func (m *Manager) CloudBackups(site *store.Site) []CloudBackup {
	root := m.OLS.SiteRoot(site.Domain)
	dirs, _ := filepath.Glob(filepath.Join(root, "restore-*"))
	slices.Reverse(dirs)
	// What a restore put aside comes last.
	slices.SortStableFunc(dirs, func(a, b string) int {
		return cmp.Compare(strings.Count(a, "/restore-inainte-"), strings.Count(b, "/restore-inainte-"))
	})
	var out []CloudBackup
	for _, d := range dirs {
		found := ""
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(d, p)
			if err != nil || strings.Count(rel, "/") > 7 || e.IsDir() && e.Name() == "data" {
				if e != nil && e.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if e.Type().IsRegular() && strings.HasSuffix("/"+rel, "/"+cloudDir+"/config/opencloud.yaml") {
				found = filepath.Dir(filepath.Dir(p))
				return fs.SkipAll
			}
			return nil
		})
		if found == "" {
			continue
		}
		if fi, err := os.Lstat(filepath.Join(found, "data")); err == nil && fi.IsDir() {
			out = append(out, CloudBackup{Dir: filepath.Base(d), path: found})
		}
	}
	return out
}

// restore replaces the files of an OpenCloud with a copy. They are copied by
// the container's user, which must own them; the current ones stay aside.
func (j *cloudJob) restore(ctx context.Context, dir string) error {
	m, site, c, name := j.m, j.site, j.old, containerName(j.site)
	list := m.CloudBackups(site)
	i := slices.IndexFunc(list, func(b CloudBackup) bool { return b.Dir == dir })
	if i < 0 {
		return errors.New("copia aleasă nu mai există")
	}
	root := m.OLS.SiteRoot(site.Domain)
	from, err := filepath.Rel(root, list[i].path)
	if err != nil {
		return err
	}
	j.step("OpenCloud se oprește")
	if err := m.Apps.Stop(ctx, name); err != nil && !errors.Is(err, docker.ErrNoSuchContainer) {
		return err
	}
	if err := m.openCloudFiles(ctx, site); err != nil {
		return err
	}
	if m.AppsUser != "" {
		if out, err := exec.CommandContext(ctx, "setfacl", "-R", "-m", "u:"+m.AppsUser+":rX", filepath.Join(root, dir)).CombinedOutput(); err != nil {
			return fmt.Errorf("setfacl: %v %s", err, out)
		}
	}
	// Named like a restored copy, so backups leave it out too.
	live, aside := filepath.Join(root, cloudDir), filepath.Join(root, "restore-inainte-"+time.Now().Format("20060102-150405"), cloudDir)
	if err := os.Mkdir(filepath.Dir(aside), 0o770); err != nil {
		return err
	}
	if err := os.Rename(live, aside); err != nil {
		return err
	}
	j.step("Se copiază fișierele")
	err = m.makeCloudDirs(site)
	if err == nil {
		tool := m.cloudTool(site, c, "umask 077; cp -R /from/config/. /etc/opencloud/ && cp -R /from/data/. /var/lib/opencloud/ && chmod -R go-rwx /etc/opencloud /var/lib/opencloud 2>/dev/null; [ -s /etc/opencloud/opencloud.yaml ]")
		tool.Binds = append(tool.Binds, filepath.Join(m.appsRoot(site), from)+":/from:ro")
		var out string
		if out, err = m.Apps.RunOnce(ctx, tool); err != nil {
			err = fmt.Errorf("copierea: %w %s", err, cut(out, 500))
		}
	}
	if err == nil {
		err = m.startCloud(ctx, site, c, j.step)
	}
	if err == nil {
		j.warnings = append(j.warnings, "fișierele dinainte sunt în "+filepath.Base(filepath.Dir(aside))+"; șterge directorul după ce verifici")
		return nil
	}
	j.step("Se revine la fișierele dinainte")
	_ = m.Apps.Remove(ctx, name)
	_ = m.openCloudFiles(ctx, site)
	if rerr := os.RemoveAll(live); rerr != nil {
		return fmt.Errorf("%w. Fișierele dinainte au rămas în %s: %v", err, filepath.Base(filepath.Dir(aside)), rerr)
	}
	if rerr := os.Rename(aside, live); rerr != nil {
		return errors.Join(err, rerr)
	}
	_ = os.Remove(filepath.Dir(aside))
	if rerr := m.startCloud(ctx, site, c, func(string) {}); rerr != nil {
		return errors.Join(err, rerr)
	}
	return fmt.Errorf("copia nu a fost folosită, OpenCloud rulează cu fișierele dinainte: %w", err)
}

// CloudLoop starts what a backup left stopped when the panel was restarted,
// and once a day asks every OpenCloud to empty its trash bins: it only does
// that when asked.
func (m *Manager) CloudLoop(ctx context.Context) {
	if m.Apps == nil {
		return
	}
	each := func(do func(*store.Site, CloudState)) {
		all, err := m.Store.Sites()
		if err != nil {
			return
		}
		for i := range all {
			if CloudInstalled(&all[i]) {
				do(&all[i], m.Cloud(&all[i]))
			}
		}
	}
	each(func(s *store.Site, st CloudState) {
		if st.Paused {
			m.resumeCloud(s)
		}
	})
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		each(func(s *store.Site, st CloudState) {
			if day := time.Now().Format(time.DateOnly); st.Purged != day && !s.Stopped() {
				if err := m.PurgeCloud(ctx, s); err != nil {
					log.Printf("opencloud %s: coșul: %v", s.Domain, err)
					return
				}
				_ = m.changeCloud(s, func(c *CloudState) { c.Purged = day })
			}
		})
	}
}

// PurgeCloud deletes the files that stayed in the trash longer than set.
func (m *Manager) PurgeCloud(ctx context.Context, site *store.Site) error {
	c := m.Cloud(site).Config
	if c.TrashPersonal == 0 && c.TrashProject == 0 {
		return nil
	}
	mu, _ := gitLocks.LoadOrStore(site.ID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return errors.New("altă operație rulează")
	}
	defer mu.(*sync.Mutex).Unlock()
	st, err := m.Apps.Inspect(ctx, containerName(site))
	if err != nil || st.Status != "running" {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	tool := m.cloudTool(site, c, "exec opencloud storage-users trash-bin purge-expired")
	tool.Env = m.cloudSpec(site, c).Env
	tool.NetworkMode = "container:" + containerName(site) // its message queue is on 127.0.0.1
	if m.AppsNetwork != "" {
		tool.NetworkMode = m.AppsNetwork
	}
	if out, err := m.Apps.RunOnce(ctx, tool); err != nil {
		return fmt.Errorf("%w %s", err, cut(out, 300))
	}
	return nil
}

// cloudQuiet: an OpenCloud that is not installed, or stopped by the panel for
// a moment, is not a site that went down.
func (m *Manager) cloudQuiet(site *store.Site) bool {
	if !IsCloud(site) {
		return false
	}
	_, busy := cloudRuns.Load(site.ID)
	return busy || !CloudInstalled(site) || m.Cloud(site).Paused
}

// CloudSites are the slugs of the OpenCloud sites, for the attack protection.
func (m *Manager) CloudSites() map[string]bool {
	out := map[string]bool{}
	all, _ := m.Store.Sites()
	for i := range all {
		if IsCloud(&all[i]) {
			out[all[i].Slug] = true
		}
	}
	return out
}
