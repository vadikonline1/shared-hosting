package osupdate

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Applier is the root half.
type Applier struct {
	Paths Paths
	Gid   int // group that may read the state
	// Debian selects apt, otherwise dnf.
	Debian bool
	// Watch lists the units that must still run afterwards.
	Watch []string
	// LockPath is shared with install/update.sh, so the two never use the
	// package manager at the same time.
	LockPath string
	// PrepareWeb puts OpenLiteSpeed's own configuration right again after
	// its package changed.
	PrepareWeb func() error
	// Cache keeps the packages of OpenLiteSpeed in use, for going back: its
	// apt repository only offers the newest one.
	Cache string
	// Healthy reports whether the panel answers through OpenLiteSpeed
	// (webAnswers when nil).
	Healthy func() bool
	// Exec runs a command (run when nil). Log receives all output.
	Exec     func(ctx context.Context, env []string, name string, args ...string) (string, error)
	Log      io.Writer
	Now      func() time.Time
	BootTime func() time.Time
	Proc     string        // /proc when empty
	Settle   time.Duration // pause before checking the services

	st      State
	aptConf string
}

const (
	lateStart = 3 * time.Hour  // how late the nightly run may still start
	maxGap    = 48 * time.Hour // after this long it runs at any hour
	lockWait  = 30 * time.Minute
	keepRuns  = 15
)

// thirdParty are packages of repositories without security metadata.
var thirdParty = regexp.MustCompile(`^(openlitespeed|ols-modsecurity|lsphp[0-9]+(-[a-z0-9-]+)?|rspamd|docker-ce(-cli|-rootless-extras)?|containerd\.io|docker-(compose|buildx)-plugin)$`)

// keepRunning must not be restarted on a live server; the restart of the
// server takes care of them.
var keepRunning = regexp.MustCompile(`^(dbus|dbus-broker|systemd-.*|user@.*|user-runtime-dir@.*|getty@.*|serial-getty@.*|console-getty|NetworkManager.*|networkd-dispatcher|auditd|polkit|gdm.*|hpanel-os-update|hpanel-update)\.service$`)

func (a *Applier) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Applier) exec(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	env := []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1", "LC_ALL=C.UTF-8"}
	if a.aptConf != "" {
		env = append(env, "APT_CONFIG="+a.aptConf)
	}
	if a.Exec != nil {
		return a.Exec(ctx, env, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if a.Log != nil {
		cmd.Stderr = io.MultiWriter(&out, a.Log)
		fmt.Fprintf(a.Log, "+ %s %s\n", name, strings.Join(args, " "))
	}
	err := cmd.Run()
	return out.String(), err
}

// install runs a package manager command, logging all of it.
func (a *Applier) install(name string, args ...string) error {
	out, err := a.exec(name, args...)
	if a.Log != nil {
		io.WriteString(a.Log, out)
	}
	if err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, lastLines(out, 3))
	}
	return nil
}

func lastLines(s string, n int) string {
	var l []string
	for _, x := range strings.Split(s, "\n") {
		if x = strings.TrimSpace(x); x != "" {
			l = append(l, x)
		}
	}
	s = strings.Join(l[max(0, len(l)-n):], " / ")
	if r := []rune(s); len(r) > 400 {
		s = string(r[:400])
	}
	return s
}

func (a *Applier) save() {
	b, _ := json.Marshal(a.st)
	if err := writeAtomic(a.Paths.State, b, 0o640, a.Gid); err != nil {
		log.Printf("os-update: %v", err)
	}
}

// due reports whether the nightly run should start now.
func due(s Settings, last, now time.Time) bool {
	if !s.On {
		return false
	}
	slot := time.Date(now.Year(), now.Month(), now.Day(), s.Hour, 0, 0, 0, now.Location())
	if slot.After(now) {
		slot = slot.AddDate(0, 0, -1)
	}
	return last.Before(slot) && now.Sub(slot) < lateStart || now.Sub(last) > maxGap
}

// Tick does what is due: a request of the panel or the nightly run.
func (a *Applier) Tick() error {
	now := a.now()
	a.st, _ = a.Paths.ReadState()
	if a.st.Since.IsZero() {
		a.st.Since = now
	}
	a.st.Running = false
	if a.st.RebootNeed && a.bootTime().After(a.st.RebootSince) {
		a.st.RebootNeed, a.st.Pending = false, false
	}
	defer a.save()

	set := a.Paths.Load()
	raw, verb := a.Paths.request()
	manual := verb != "" && raw != a.st.Request
	if manual {
		a.st.Request = raw
		if verb == Reboot {
			return a.reboot()
		}
	}
	last := a.st.Last().At
	if last.IsZero() {
		last = a.st.Since
	}
	if !manual && !due(set, last, now) {
		return nil
	}
	unlock, err := lock(a.LockPath, lockWait)
	if err != nil {
		return err // tried again at the next tick
	}
	defer unlock()
	a.st.Running = true
	a.save()
	r := a.update(manual)
	a.st.Running = false
	a.st.Runs = append([]Run{r}, a.st.Runs...)
	a.st.Runs = a.st.Runs[:min(len(a.st.Runs), keepRuns)]
	a.st.Pending = a.st.Pending || len(r.Changes) > 0
	if need := a.rebootNeeded(); need && !a.st.RebootNeed {
		a.st.RebootNeed, a.st.RebootSince = true, a.now()
	} else if !need {
		a.st.RebootNeed = false
	}
	if a.st.RebootNeed && a.st.Pending && set.Reboot && !manual && r.OK {
		return a.reboot()
	}
	if !r.OK {
		return errors.New(r.Message)
	}
	return nil
}

func (a *Applier) reboot() error {
	a.st.Pending = false
	a.save()
	_, err := a.exec("systemctl", "reboot")
	return err
}

func lock(path string, wait time.Duration) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(wait); ; time.Sleep(5 * time.Second) {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return func() { f.Close() }, nil
		}
		if time.Now().After(end) {
			f.Close()
			return nil, fmt.Errorf("actualizarea panelului ține sistemul ocupat: %v", err)
		}
	}
}

// update installs everything and checks the services. It goes on after an
// error: whatever could be updated is, and the services are always checked.
func (a *Applier) update(manual bool) Run {
	r := Run{At: a.now(), Manual: manual}
	var problems []string
	fail := func(err error) {
		if err != nil {
			log.Printf("os-update: %v", err)
			problems = append(problems, err.Error())
		}
	}
	if a.Debian {
		f, err := os.CreateTemp("", "hpanel-apt-*.conf")
		if err == nil {
			io.WriteString(f, aptConf)
			f.Close()
			a.aptConf = f.Name()
			defer func() { os.Remove(f.Name()); a.aptConf = "" }()
		}
		fail(err)
	}
	before, err := a.packages()
	if err != nil {
		fail(err)
		r.Message = strings.Join(problems, "; ")
		return r
	}
	running := a.active()
	webWasUp := a.healthy(1)
	a.keepWeb(before["openlitespeed"], "")

	fail(a.security())
	fail(a.others(before, manual))

	after, err := a.packages()
	fail(err)
	if err == nil {
		r.Changes = diff(before, after)
	}
	webChanged := before["openlitespeed"] != after["openlitespeed"] && after["openlitespeed"] != ""
	if webChanged && a.PrepareWeb != nil {
		fail(a.PrepareWeb())
	}
	if len(r.Changes) > 0 {
		a.restart(r.Changes, running)
		a.sleep()
		fail(a.revive(running))
	}
	// The old process may go on answering when the new version can't start.
	webDown := webChanged && running["lsws"] && !a.active()["lsws"]
	if webWasUp && len(r.Changes) > 0 && (webDown || !a.healthy(15)) {
		if webChanged && before["openlitespeed"] != "" {
			fail(a.undoWeb(before["openlitespeed"]))
			if after, err = a.packages(); err == nil {
				r.Changes = diff(before, after)
			}
		} else {
			fail(errors.New("panelul nu mai răspunde pe 443"))
		}
	} else if webChanged {
		a.st.HoldWeb = false
	}
	if webChanged && !a.st.HoldWeb {
		a.keepWeb(after["openlitespeed"], before["openlitespeed"])
	}
	r.OK, r.Message = len(problems) == 0, strings.Join(problems, "; ")
	return r
}

func (a *Applier) sleep() {
	if a.Settle > 0 {
		time.Sleep(a.Settle)
	}
}

// packages maps installed packages to their versions.
func (a *Applier) packages() (map[string]string, error) {
	var out string
	var err error
	if a.Debian {
		out, err = a.exec("dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n")
	} else {
		out, err = a.exec("rpm", "-qa", "--qf", "ii \t%{NAME}\t%{VERSION}-%{RELEASE}\n")
	}
	if err != nil {
		return nil, fmt.Errorf("lista pachetelor: %v: %s", err, lastLines(out, 2))
	}
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 || !strings.HasPrefix(f[0], "ii") {
			continue
		}
		// Several kernels are installed side by side: all of them count.
		if v := m[f[1]]; v != "" && v != f[2] {
			vs := append(strings.Split(v, ", "), f[2])
			sort.Strings(vs)
			f[2] = strings.Join(slices.Compact(vs), ", ")
		}
		m[f[1]] = f[2]
	}
	return m, nil
}

func diff(before, after map[string]string) []Change {
	var out []Change
	for n, v := range after {
		if before[n] != v {
			out = append(out, Change{Name: n, Old: before[n], New: v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// aptConf is added to the server's configuration for these runs (read
// through APT_CONFIG). The origins are in /etc/apt/apt.conf.d/99hpanel-os-update,
// because lists set here would only be extended by the stock files.
const aptConf = `Dpkg::Options { "--force-confdef"; "--force-confold"; };
DPkg::Lock::Timeout "600";
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
`

func (a *Applier) security() error {
	if !a.Debian {
		return a.install("dnf", "-y", "--refresh", "upgrade", "--security")
	}
	return errors.Join(a.install("apt-get", "-q", "update"), a.install("unattended-upgrade", "-v"))
}

// others updates the packages of the other repositories.
func (a *Applier) others(installed map[string]string, manual bool) error {
	held := map[string]bool{}
	if a.Debian {
		out, _ := a.exec("apt-mark", "showhold")
		for _, h := range strings.Fields(out) {
			held[h] = true
		}
	}
	var names []string
	for n := range installed {
		if thirdParty.MatchString(n) && !held[n] && !((n == "openlitespeed" || n == wafPkg) && a.st.HoldWeb && !manual) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	if a.Debian {
		return a.install("apt-get", append([]string{"-y", "-q", "install", "--only-upgrade"}, names...)...)
	}
	return a.install("dnf", append([]string{"-y", "upgrade"}, names...)...)
}

// active lists the watched units that run now.
func (a *Applier) active() map[string]bool {
	m := map[string]bool{}
	for _, u := range a.Watch {
		if out, _ := a.exec("systemctl", "is-active", u); strings.TrimSpace(out) == "active" {
			m[u] = true
		}
	}
	return m
}

// mapped matches executable code of a package that was replaced on disk.
var mapped = regexp.MustCompile(`(?m)^\S+ ..x\S* .* (/usr/|/lib|/bin/|/sbin/|/opt/)\S* \(deleted\)$`)

// stale lists the services that still run replaced code. It reads /proc
// instead of asking needrestart or dnf, so both families behave the same.
func (a *Applier) stale() []string {
	proc := a.Proc
	if proc == "" {
		proc = "/proc"
	}
	dirs, _ := filepath.Glob(filepath.Join(proc, "[0-9]*"))
	units := map[string]bool{}
	for _, d := range dirs {
		cg, err := os.ReadFile(filepath.Join(d, "cgroup"))
		if err != nil {
			continue
		}
		u := unitOf(string(cg))
		if u == "" || units[u] {
			continue
		}
		if m, err := os.ReadFile(filepath.Join(d, "maps")); err == nil && mapped.Match(m) {
			units[u] = true
		}
	}
	// Processes of the sites' containers replace their own files; Docker is
	// restarted only for its own packages.
	delete(units, "hpapps-docker.service")
	return slices.Collect(maps.Keys(units))
}

// unitOf returns the outermost service of a /proc/<pid>/cgroup file.
func unitOf(cgroup string) string {
	for _, l := range strings.Split(cgroup, "\n") {
		_, path, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		_, path, _ = strings.Cut(path, ":")
		for _, c := range strings.Split(path, "/") {
			if strings.HasSuffix(c, ".service") {
				return c
			}
		}
	}
	return ""
}

func (a *Applier) restart(changed []Change, running map[string]bool) {
	units := a.stale()
	for _, c := range changed {
		if c.Name == "openlitespeed" && running["lsws"] {
			units = append(units, "lsws.service")
		}
		if strings.HasPrefix(c.Name, "docker-ce") || c.Name == "containerd.io" {
			units = append(units, "hpapps-docker.service")
		}
	}
	for i, u := range units {
		if u == "lshttpd.service" { // OpenLiteSpeed's unit has two names
			units[i] = "lsws.service"
		}
	}
	sort.Strings(units)
	for _, u := range slices.Compact(units) {
		if keepRunning.MatchString(u) {
			continue
		}
		if out, err := a.exec("systemctl", "try-restart", "--", u); err != nil {
			log.Printf("os-update: %s: %v %s", u, err, lastLines(out, 2))
		}
	}
}

// revive starts what no longer runs and reports what stays down.
func (a *Applier) revive(running map[string]bool) error {
	now := a.active()
	var down []string
	for u := range running {
		if !now[u] {
			a.exec("systemctl", "restart", "--", u)
			down = append(down, u)
		}
	}
	if len(down) == 0 {
		return nil
	}
	a.sleep()
	now = a.active()
	down = slices.DeleteFunc(down, func(u string) bool { return now[u] })
	if len(down) == 0 {
		return nil
	}
	sort.Strings(down)
	return fmt.Errorf("nu mai rulează: %s", strings.Join(down, ", "))
}

// wafPkg is the web server's ModSecurity module, released together with it.
const wafPkg = "ols-modsecurity"

// undoWeb goes back to the OpenLiteSpeed version that worked.
func (a *Applier) undoWeb(old string) error {
	a.st.HoldWeb = true
	var err error
	// The filter's module needs a web server at least as new as itself. The
	// sites work without it until the version that fits is back.
	if now, _ := a.packages(); now[wafPkg] != "" {
		tool := "dnf"
		if a.Debian {
			tool = "apt-get"
		}
		if err := a.install(tool, "-y", "remove", wafPkg); err != nil {
			log.Printf("os-update: %v", err)
		}
		defer func() {
			pkg := wafPkg + "-" + old
			if a.Debian {
				pkg = wafPkg + "=" + old
			}
			if err := a.install(tool, "-y", "install", pkg); err != nil {
				log.Printf("os-update: filtrul web rămâne oprit până la următoarea actualizare: %v", err)
				return
			}
			a.exec("systemctl", "restart", "--", "lsws")
		}()
	}
	if a.Debian {
		pkg := "openlitespeed=" + old
		if deb := a.keptWeb(old); deb != "" {
			pkg = deb
		}
		err = a.install("apt-get", "-y", "-q", "--allow-downgrades", "install", pkg)
	} else {
		err = a.install("dnf", "-y", "downgrade", "openlitespeed-"+old)
	}
	if err == nil && a.PrepareWeb != nil {
		err = a.PrepareWeb()
	}
	a.exec("systemctl", "restart", "--", "lsws")
	a.sleep()
	if err == nil && a.healthy(15) && (a.active()["lsws"] || !slices.Contains(a.Watch, "lsws")) {
		return fmt.Errorf("versiunea nouă OpenLiteSpeed nu a pornit corect, am revenit la %s", old)
	}
	return errors.Join(errors.New("panelul nu mai răspunde pe 443, nici după revenirea la OpenLiteSpeed "+old), err)
}

func (a *Applier) webDir(version string) string {
	return filepath.Join(a.Cache, "openlitespeed", version)
}

// keptWeb returns the kept package of a version, if there is one.
func (a *Applier) keptWeb(version string) string {
	if a.Cache == "" || version == "" {
		return ""
	}
	debs, _ := filepath.Glob(filepath.Join(a.webDir(version), "*.deb"))
	if len(debs) == 0 {
		return ""
	}
	return debs[0]
}

// keepWeb downloads the package of the installed version and removes the
// others except previous. Rocky's repository keeps old versions, so there
// dnf downgrade is enough. Without a kept package only going back fails.
func (a *Applier) keepWeb(version, previous string) {
	if !a.Debian || a.Cache == "" || version == "" || a.keptWeb(version) != "" {
		return
	}
	dir := a.webDir(version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("os-update: %v", err)
		return
	}
	if out, err := a.exec("sh", "-c", `cd "$1" && exec apt-get -q download "$2"`, "sh", dir, "openlitespeed="+version); err != nil {
		log.Printf("os-update: pachetul openlitespeed %s nu a putut fi păstrat: %s", version, lastLines(out, 2))
		os.Remove(dir)
		return
	}
	kept, _ := os.ReadDir(filepath.Dir(dir))
	for _, e := range kept {
		if previous != "" && e.Name() != version && e.Name() != previous {
			os.RemoveAll(filepath.Join(filepath.Dir(dir), e.Name()))
		}
	}
}

func (a *Applier) healthy(tries int) bool {
	check := a.Healthy
	if check == nil {
		check = webAnswers
	}
	for i := 0; i < tries; i++ {
		if i > 0 && a.Settle > 0 {
			time.Sleep(2 * time.Second)
		}
		if check() {
			return true
		}
	}
	return false
}

func webAnswers() bool {
	// The certificate is the panel host's (or self-signed), not localhost's.
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer c.CloseIdleConnections()
	resp, err := c.Get("https://127.0.0.1/login")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

var kernelState = regexp.MustCompile(`(?m)^NEEDRESTART-KSTA: *([0-9])`)

// rebootNeeded asks the distribution's tools.
func (a *Applier) rebootNeeded() bool {
	if a.Debian {
		if _, err := os.Stat("/run/reboot-required"); err == nil {
			return true
		}
		out, _ := a.exec("needrestart", "-b", "-k")
		m := kernelState.FindStringSubmatch(out)
		return m != nil && (m[1] == "2" || m[1] == "3")
	}
	_, err := a.exec("dnf", "-q", "needs-restarting", "-r")
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 1
}

func (a *Applier) bootTime() time.Time {
	if a.BootTime != nil {
		return a.BootTime()
	}
	b, _ := os.ReadFile("/proc/stat")
	for _, l := range strings.Split(string(b), "\n") {
		var t int64
		if n, _ := fmt.Sscanf(l, "btime %d", &t); n == 1 {
			return time.Unix(t, 0)
		}
	}
	return time.Time{}
}
