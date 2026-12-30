package services

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeSystemctl: "show" prints $DIR/show; anything else is logged and
// flips the unit's state in the show file.
func fakeSystemctl(t *testing.T, dir string) string {
	p := filepath.Join(dir, "systemctl")
	script := `#!/bin/sh
D=` + dir + `
if [ "$1" = show ]; then cat $D/show; exit 0; fi
echo "$*" >> $D/log
case "$1" in
  enable) sed -i "/^Id=$4.service/{n;n;s/ActiveState=.*/ActiveState=active/;n;s/=.*/=enabled/}" $D/show ;;
  disable) sed -i "/^Id=$4.service/{n;n;s/ActiveState=.*/ActiveState=inactive/;n;s/=.*/=disabled/}" $D/show ;;
esac
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

const show = `Id=lsws.service
LoadState=loaded
ActiveState=active
UnitFileState=enabled
MemoryCurrent=52428800
ActiveEnterTimestamp=Wed 2026-12-16 01:00:00 UTC

Id=dovecot.service
LoadState=loaded
ActiveState=active
UnitFileState=enabled
MemoryCurrent=[not set]
ActiveEnterTimestamp=

Id=hpapps-docker.service
LoadState=loaded
ActiveState=inactive
UnitFileState=disabled
MemoryCurrent=18446744073709551615
ActiveEnterTimestamp=

Id=redis.service
LoadState=not-found
ActiveState=inactive
UnitFileState=
MemoryCurrent=
ActiveEnterTimestamp=
`

func TestValidate(t *testing.T) {
	for _, r := range []Request{{Unit: "lsws", Action: "restart", Auto: false}, {Unit: "mariadb", Action: "stop", Auto: false}, {Unit: "hpapps-docker", Action: "start", Auto: false}} {
		if err := r.Validate(); err != nil {
			t.Error(r, err)
		}
	}
	for _, r := range []Request{{Unit: "lsws", Action: "stop", Auto: false}, {Unit: "sshd", Action: "stop", Auto: false}, {Unit: "mariadb", Action: "mask", Auto: false}, {Unit: "--now", Action: "start", Auto: false}} {
		if r.Validate() == nil {
			t.Error("accepted", r)
		}
	}
	if a := (Request{Unit: "mariadb", Action: "stop"}).Args(); strings.Join(a, " ") != "disable --now -- mariadb" {
		t.Fatal(a)
	}
}

// A crashed service nobody needs is disabled; one that a site needs is
// started again and stays visible to the monitor.
func TestCrashedDocker(t *testing.T) {
	for _, needed := range []bool{false, true} {
		d := t.TempDir()
		spool := filepath.Join(d, "spool")
		os.Mkdir(spool, 0o755)
		os.WriteFile(filepath.Join(d, "show"), []byte("Id=hpapps-docker.service\nLoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n"), 0o644)
		sc := fakeSystemctl(t, d)
		need := map[string]bool{"apps": needed}
		c := &Controller{Spool: spool, Systemctl: sc, Auto: func() bool { return true }, Needed: func() map[string]bool { return need }}
		if err := c.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		Apply(spool, filepath.Join(d, "r.json"), sc)
		logb, _ := os.ReadFile(filepath.Join(d, "log"))
		want := "disable --now -- hpapps-docker\n"
		if needed {
			want = "enable --now -- hpapps-docker\n"
		}
		if string(logb) != want {
			t.Fatalf("needed=%v: %q", needed, logb)
		}
		got := DropUnneeded(map[string]string{"hpapps-docker": "failed", "mariadb": "failed", "dovecot": "active"}, need)
		if _, seen := got["hpapps-docker"]; seen != needed || got["mariadb"] != "failed" || got["dovecot"] != "active" {
			t.Fatalf("needed=%v: %v", needed, got)
		}
	}
}

func TestApplyAndReconcile(t *testing.T) {
	d := t.TempDir()
	spool := filepath.Join(d, "spool")
	os.Mkdir(spool, 0o755)
	os.WriteFile(filepath.Join(d, "show"), []byte(show), 0o644)
	sc := fakeSystemctl(t, d)
	res := filepath.Join(d, "result.json")

	states, err := States(t.Context(), sc)
	if err != nil || len(states) != 3 {
		t.Fatalf("%v %v", states, err)
	}
	if states[0].Memory != 50<<20 || states[2].Memory != 0 || states[0].Since.IsZero() {
		t.Fatalf("%+v", states)
	}

	// A forged request (not in the allowlist) and a valid one.
	os.WriteFile(filepath.Join(spool, "1.json"), []byte(`{"unit":"sshd","action":"stop"}`), 0o644)
	os.WriteFile(filepath.Join(spool, "2.json"), []byte(`{"unit":"x","action":"stop","extra":1}`), 0o644)
	if err := Submit(spool, Request{Unit: "sshd", Action: "stop"}); err == nil {
		t.Fatal("submit accepted sshd")
	}
	if err := Submit(spool, Request{Unit: "lsws", Action: "restart"}); err != nil {
		t.Fatal(err)
	}
	if err := Apply(spool, res, sc); err != nil {
		t.Fatal(err)
	}
	logb, _ := os.ReadFile(filepath.Join(d, "log"))
	if string(logb) != "restart -- lsws\n" {
		t.Fatalf("log %q", logb)
	}
	if left, _ := os.ReadDir(spool); len(left) != 0 {
		t.Fatal("spool not emptied")
	}
	r := Results(res)
	errs, okLSWS := 0, false
	for _, x := range r {
		if x.Error != "" {
			errs++
		} else if x.Unit == "lsws" {
			okLSWS = true
		}
	}
	if len(r) != 3 || errs != 2 || !okLSWS {
		t.Fatalf("%+v", r)
	}

	// Automatic mode: no mail sites -> dovecot stops; apps -> docker starts.
	need := map[string]bool{"apps": true}
	auto := true
	var logged []string
	c := &Controller{Spool: spool, ResultPath: res, Systemctl: sc, Auto: func() bool { return auto }, Needed: func() map[string]bool { return need }, Log: func(m string) { logged = append(logged, m) }}
	if err := c.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	Apply(spool, res, sc)
	logb, _ = os.ReadFile(filepath.Join(d, "log"))
	if !strings.Contains(string(logb), "disable --now -- dovecot") || !strings.Contains(string(logb), "enable --now -- hpapps-docker") || len(logged) != 2 {
		t.Fatalf("%s %v", logb, logged)
	}
	// Stable now: nothing more to do.
	c.Reconcile(t.Context())
	if left, _ := os.ReadDir(spool); len(left) != 0 {
		t.Fatal("reconcile not idempotent")
	}
	auto = false
	need = map[string]bool{}
	c.Reconcile(t.Context())
	if left, _ := os.ReadDir(spool); len(left) != 0 {
		t.Fatal("auto off still acted")
	}

	// Ensure starts what a need depends on and waits for it.
	go func() {
		for i := 0; i < 50; i++ {
			time.Sleep(200 * time.Millisecond)
			Apply(spool, res, sc)
		}
	}()
	if err := c.Ensure(t.Context(), "mail", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	logb, _ = os.ReadFile(filepath.Join(d, "log"))
	if !strings.Contains(string(logb), "enable --now -- dovecot") {
		t.Fatal(string(logb))
	}
}

// Held mail is changed by root, with nothing but message ids from the panel.
func TestEximQueue(t *testing.T) {
	const id = "1xisYo-00000000eZR-0Xvy"
	for _, r := range []Request{
		{Unit: EximQueue, Action: "stop", Msgs: []string{id}},
		{Unit: EximQueue, Action: "remove"},
		{Unit: EximQueue, Action: "remove", Msgs: []string{"-bS"}},
		{Unit: EximQueue, Action: "deliver", Msgs: []string{id, "x;id"}},
		{Unit: "mariadb", Action: "restart", Msgs: []string{id}},
	} {
		if r.Validate() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	d := t.TempDir()
	spool, res := filepath.Join(d, "services"), filepath.Join(d, "result.json")
	os.Mkdir(spool, 0o700)
	var got []string
	old := runCmd
	defer func() { runCmd = old }()
	runCmd = func(name string, args ...string) error {
		got = append(got, strings.Join(args, " "))
		return nil
	}
	c := &Controller{Spool: spool}
	ids := make([]string, MaxMsgs+1)
	for i := range ids {
		ids[i] = id
	}
	if err := c.MailQueue("remove", ids); err != nil {
		t.Fatal(err)
	}
	if err := c.MailQueue("deliver", ids[:1]); err != nil {
		t.Fatal(err)
	}
	if err := Apply(spool, res, "false"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || strings.Count(got[0], id) != MaxMsgs || got[1] != "-Mrm "+id || got[2] != "-Mt "+id || !strings.HasSuffix(got[3], " -M "+id) {
		t.Fatalf("%q", got)
	}
	if r := Results(res); len(r) != 0 {
		t.Fatalf("%+v", r)
	}
}

// An automatic stop during an install or update made the installer fail.
func TestNoAutoStopWhileInstalling(t *testing.T) {
	d := t.TempDir()
	spool := filepath.Join(d, "spool")
	os.Mkdir(spool, 0o755)
	os.WriteFile(filepath.Join(d, "show"), []byte(show), 0o644)
	sc := fakeSystemctl(t, d)
	old := installLock
	installLock = filepath.Join(d, "lock")
	t.Cleanup(func() { installLock = old })
	f, err := os.Create(installLock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	run := func() string {
		t.Helper()
		for _, r := range []Request{{Unit: "dovecot", Action: "stop", Auto: true}, {Unit: "lsws", Action: "restart"}} {
			if err := Submit(spool, r); err != nil {
				t.Fatal(err)
			}
		}
		if err := Apply(spool, filepath.Join(d, "result.json"), sc); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(d, "log"))
		return string(b)
	}
	if got := run(); strings.Contains(got, "dovecot") || !strings.Contains(got, "restart -- lsws") {
		t.Fatalf("while installing: %q", got)
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if got := run(); !strings.Contains(got, "disable --now -- dovecot") {
		t.Fatalf("after: %q", got)
	}
}
