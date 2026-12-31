package osupdate

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fake is a server: packages, services and the commands that change them.
type fake struct {
	t         *testing.T
	pkgs      map[string]string
	next      map[string]string // versions an upgrade brings
	down      map[string]bool   // units that do not run
	broken    string            // unit that stops for good when restarted
	reboot    bool
	failCmd   string
	calls     []string
	webBroken func(ols string) bool
}

func (f *fake) exec(_ context.Context, _ []string, name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	if f.failCmd != "" && strings.HasPrefix(c, f.failCmd) {
		return "Error: no network\n", errors.New("exit status 1")
	}
	up := func(match func(string) bool) {
		for n, v := range f.next {
			if match(n) {
				f.pkgs[n] = v
			}
		}
	}
	switch {
	case strings.HasPrefix(c, "rpm -qa"), strings.HasPrefix(c, "dpkg-query"):
		var b strings.Builder
		for n, v := range f.pkgs {
			b.WriteString("ii \t" + n + "\t" + v + "\n")
		}
		return b.String(), nil
	case strings.Contains(c, "upgrade --security"), strings.HasPrefix(c, "unattended-upgrade"):
		up(func(n string) bool { return !thirdParty.MatchString(n) })
	case strings.HasPrefix(c, "dnf -y upgrade"), strings.Contains(c, "--only-upgrade"):
		up(func(n string) bool { return slices.Contains(args, n) })
	case strings.HasPrefix(c, "dnf -y downgrade openlitespeed-"):
		f.pkgs["openlitespeed"] = strings.TrimPrefix(args[2], "openlitespeed-")
	case strings.Contains(c, "apt-get -q download"): // sh -c <script> sh <dir> <package>
		v := strings.TrimPrefix(args[4], "openlitespeed=")
		os.WriteFile(filepath.Join(args[3], "ols.deb"), []byte(v), 0o600)
	case strings.Contains(c, "--allow-downgrades"):
		b, err := os.ReadFile(args[len(args)-1])
		if err != nil {
			return "Version not found", err
		}
		f.pkgs["openlitespeed"] = string(b)
	case strings.HasPrefix(c, "systemctl is-active"):
		if f.down[args[1]] {
			return "inactive\n", errors.New("exit status 3")
		}
		return "active\n", nil
	case name == "systemctl" && strings.HasSuffix(args[0], "restart"):
		if u := strings.TrimSuffix(args[2], ".service"); u == f.broken {
			f.down[u] = true
		}
	case strings.Contains(c, "needs-restarting -r"):
		if f.reboot {
			return "", exec.Command("sh", "-c", "exit 1").Run()
		}
	case strings.HasPrefix(c, "needrestart -b -k"):
		if f.reboot {
			return "NEEDRESTART-KSTA: 3\n", nil
		}
		return "NEEDRESTART-KSTA: 1\n", nil
	}
	return "", nil
}

func (f *fake) called(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// process adds one to the fake /proc.
func process(t *testing.T, a *Applier, pid int, unit, maps string) {
	t.Helper()
	d := filepath.Join(a.Proc, strconv.Itoa(pid))
	os.MkdirAll(d, 0o700)
	os.WriteFile(filepath.Join(d, "cgroup"), []byte("0::/system.slice/"+unit+".service/sub\n"), 0o600)
	os.WriteFile(filepath.Join(d, "maps"), []byte(maps), 0o600)
}

func setup(t *testing.T) (*Applier, *fake, *time.Time) {
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "run"), 0o700)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.Local)
	f := &fake{t: t, down: map[string]bool{}, pkgs: map[string]string{"openssl": "3.0-1", "openlitespeed": "1.8.0", "bash": "5"}, next: map[string]string{}}
	a := &Applier{Paths: NewPaths(d, d), Gid: -1, Proc: filepath.Join(d, "proc"), Watch: []string{"lsws", "sshd", "exim"}, Exec: f.exec,
		Now: func() time.Time { return now }, BootTime: func() time.Time { return time.Time{} },
		Healthy: func() bool { return f.webBroken == nil || !f.webBroken(f.pkgs["openlitespeed"]) }}
	return a, f, &now
}

func (a *Applier) state(t *testing.T) State {
	t.Helper()
	st, ok := a.Paths.ReadState()
	if !ok {
		t.Fatal("no state")
	}
	return st
}

func TestSchedule(t *testing.T) {
	a, f, now := setup(t)
	tick := func() {
		t.Helper()
		if err := a.Tick(); err != nil {
			t.Fatal(err)
		}
	}
	tick()
	if len(a.state(t).Runs) != 0 {
		t.Fatal("ran at noon, right after the install")
	}
	*now = time.Date(2026, 12, 26, 4, 5, 0, 0, time.Local)
	tick()
	tick()
	if n := len(a.state(t).Runs); n != 1 {
		t.Fatalf("%d runs in one night", n)
	}
	// Off: nothing, but a request still works, once.
	if err := a.Paths.Save(Settings{On: false, Hour: 4}); err != nil {
		t.Fatal(err)
	}
	*now = now.AddDate(0, 0, 5)
	tick()
	if len(a.state(t).Runs) != 1 {
		t.Fatal("ran although off")
	}
	a.Paths.Ask(Install, *now)
	tick()
	tick()
	if st := a.state(t); len(st.Runs) != 2 || !st.Runs[0].Manual {
		t.Fatalf("%+v", st)
	}
	// The server was off at night for days: do not wait for the next one.
	a.Paths.Save(Settings{On: true, Hour: 4})
	*now = time.Date(2027, 1, 3, 15, 0, 0, 0, time.Local)
	tick()
	if len(a.state(t).Runs) != 3 {
		t.Fatal("did not catch up")
	}
	if f.called("systemctl reboot") != 0 {
		t.Fatal("rebooted")
	}
}

func TestUpdate(t *testing.T) {
	for _, debian := range []bool{false, true} {
		a, f, now := setup(t)
		a.Debian = debian
		prepared := 0
		a.PrepareWeb = func() error { prepared++; return nil }
		f.next = map[string]string{"openssl": "3.0-2", "openlitespeed": "1.8.5", "kernel": "6.2"}
		old := "7f0-7f1 r-xp 00003000 00:2b 844653   /usr/lib64/libssl.so.3.5 (deleted)\n"
		for i, u := range []string{"sshd", "exim", "dbus-broker", "systemd-logind", "hpanel-os-update", "hpapps-docker"} {
			process(t, a, i+1, u, old)
		}
		process(t, a, 50, "mariadb", "7f0-7f1 rw-s 00000000 00:13 47721  /[aio] (deleted)\n7f0-7f1 r-xp 00000000 00:2b 1  /usr/lib64/libssl.so.3.6\n")
		f.reboot = true
		a.Paths.Ask(Install, *now)
		if err := a.Tick(); err != nil {
			t.Fatal(err)
		}
		st := a.state(t)
		if r := st.Last(); !r.OK || len(r.Changes) != 3 || r.Changes[2] != (Change{"openssl", "3.0-1", "3.0-2"}) || !st.RebootNeed {
			t.Fatalf("debian=%v %+v", debian, st)
		}
		if prepared != 1 || f.called("systemctl try-restart -- lsws.service") != 1 || f.called("systemctl try-restart -- sshd.service") != 1 ||
			f.called("systemctl try-restart -- dbus") != 0 || f.called("systemctl try-restart -- systemd-") != 0 || f.called("systemctl try-restart -- hpanel-os") != 0 ||
			f.called("systemctl try-restart -- hpapps-docker") != 0 || f.called("systemctl try-restart -- mariadb") != 0 {
			t.Fatalf("restarts: %v", f.calls)
		}
		if _, s, b := st.Notice(); !strings.Contains(s, "3 pachete") || !strings.Contains(b, "repornit") {
			t.Fatalf("%q %q", s, b)
		}
		// Restarted by hand since then.
		f.reboot = false
		a.BootTime = func() time.Time { return now.Add(time.Hour) }
		*now = now.Add(2 * time.Hour)
		a.Tick()
		if a.state(t).RebootNeed {
			t.Fatal("still asks for a restart")
		}
	}
}

func TestProblems(t *testing.T) {
	// The package manager fails: reported, the services are left alone.
	a, f, now := setup(t)
	f.failCmd = "dnf -y --refresh"
	a.Paths.Ask(Install, *now)
	if a.Tick() == nil || a.state(t).Last().OK || !strings.Contains(a.state(t).Last().Message, "no network") {
		t.Fatalf("%+v", a.state(t))
	}
	// A service that does not come back; one that was already off is not reported.
	a, f, now = setup(t)
	f.next["openssl"] = "3.0-2"
	f.broken, f.down["sshd"] = "exim", true
	process(t, a, 7, "exim", "7f0-7f1 r-xp 00003000 00:2b 844653 /usr/sbin/exim (deleted)\n")
	a.Paths.Ask(Install, *now)
	a.Tick()
	if r := a.state(t).Last(); r.OK || r.Message != "nu mai rulează: exim" {
		t.Fatalf("%+v", r)
	}
	// OpenLiteSpeed's new version does not answer: go back, and stay there
	// until someone asks.
	a, f, now = setup(t)
	f.next["openlitespeed"] = "1.9.0"
	f.webBroken = func(v string) bool { return v == "1.9.0" }
	a.Paths.Ask(Install, *now)
	a.Tick()
	if st := a.state(t); f.pkgs["openlitespeed"] != "1.8.0" || !st.HoldWeb || st.Last().OK || len(st.Last().Changes) != 0 {
		t.Fatalf("%+v %v", st, f.pkgs)
	}
	*now = time.Date(2026, 12, 26, 4, 5, 0, 0, time.Local)
	if err := a.Tick(); err != nil || f.pkgs["openlitespeed"] != "1.8.0" {
		t.Fatalf("tried the broken version again: %v", err)
	}
	f.webBroken = nil
	a.Paths.Ask(Install, *now)
	a.Tick()
	if f.pkgs["openlitespeed"] != "1.9.0" || a.state(t).HoldWeb {
		t.Fatal("a request does not try again")
	}
}

// The apt repository has only the newest version, so going back needs the
// package that was kept while it was in use.
func TestWebRollbackDebian(t *testing.T) {
	a, f, now := setup(t)
	a.Debian, a.Cache = true, t.TempDir()
	a.Tick()
	step := func(next string) State {
		*now = now.Add(time.Hour)
		f.next["openlitespeed"] = next
		a.Paths.Ask(Install, *now)
		a.Tick()
		return a.state(t)
	}
	kept := func() string {
		m, _ := filepath.Glob(filepath.Join(a.Cache, "openlitespeed", "*"))
		for i := range m {
			m[i] = filepath.Base(m[i])
		}
		return strings.Join(m, " ")
	}
	step("1.8.1")
	if st := step("1.9.0"); !st.Last().OK || kept() != "1.8.1 1.9.0" {
		t.Fatalf("kept %q, %+v", kept(), st.Last())
	}
	f.webBroken = func(v string) bool { return v == "2.0.0" }
	if st := step("2.0.0"); f.pkgs["openlitespeed"] != "1.9.0" || !st.HoldWeb || !strings.Contains(st.Last().Message, "am revenit la 1.9.0") {
		t.Fatalf("%v %+v", f.pkgs, st)
	}
}

// The web filter's module needs a web server at least as new as itself, so it
// steps aside while the web server goes back.
func TestWebRollbackFilter(t *testing.T) {
	for _, debian := range []bool{false, true} {
		a, f, _ := setup(t)
		a.Debian, a.Cache = debian, t.TempDir()
		f.pkgs[wafPkg] = "1.8.0"
		f.next["openlitespeed"], f.next[wafPkg] = "2.0.0", "2.0.0"
		a.Tick()
		f.webBroken = func(v string) bool { return v == "2.0.0" }
		a.Paths.Ask(Install, a.Now())
		a.Tick()
		at := func(s string) int {
			return slices.IndexFunc(f.calls, func(c string) bool { return strings.Contains(c, s) })
		}
		remove, back := at("-y remove "+wafPkg), at("downgrade")
		again := at("-y install " + wafPkg + "-1.8.0")
		if debian {
			again = at("-y install " + wafPkg + "=1.8.0")
		}
		if remove < 0 || back < remove || again < back {
			t.Errorf("debian=%v: %d %d %d in %q", debian, remove, back, again, f.calls)
		}
	}
}

func TestReboot(t *testing.T) {
	a, f, now := setup(t)
	a.Tick()
	a.Paths.Save(Settings{On: true, Hour: 4, Reboot: true})
	f.reboot, f.next["openssl"] = true, "3.0-2"
	for i := 0; i < 3; i++ { // it keeps asking although nothing changes
		*now = time.Date(2026, 12, 26+i, 4, 5, 0, 0, time.Local)
		a.Tick()
	}
	if n := f.called("systemctl reboot"); n != 1 {
		t.Fatalf("%d automatic restarts", n)
	}
	a.Paths.Ask(Reboot, *now)
	a.Tick()
	a.Tick() // after the boot: the same request is not obeyed again
	if n := f.called("systemctl reboot"); n != 2 {
		t.Fatalf("%d restarts", n)
	}
}

func TestPanelFiles(t *testing.T) {
	a, _, _ := setup(t)
	p := a.Paths
	for _, bad := range []string{`{"hour":99,"on":true}`, `x`, `{"hour":-1}`} {
		os.WriteFile(p.Settings, []byte(bad), 0o600)
		if p.Load() != Defaults() {
			t.Errorf("%s accepted", bad)
		}
	}
	os.WriteFile(p.Request, []byte("install; rm -rf /\n"), 0o600)
	if _, v := p.request(); v != "" {
		t.Errorf("verb %q", v)
	}
	os.Remove(p.Request)
	os.WriteFile(p.Request+".x", []byte("reboot 1"), 0o600)
	os.Symlink(p.Request+".x", p.Request)
	if _, v := p.request(); v != "" {
		t.Error("followed a link")
	}
	if p.Save(Settings{Hour: 24}) == nil || p.Ask("format", time.Now()) == nil {
		t.Error("invalid input saved")
	}
}
