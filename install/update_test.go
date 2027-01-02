package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestUpdateFollowsMain runs update.sh against a real git remote that also
// has a newer branch and a tag called "main": only the main branch counts.
func TestUpdateFollowsMain(t *testing.T) {
	for _, c := range []string{"bash", "git", "flock"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skip(c + " missing")
		}
	}
	d := t.TempDir()
	env := append(os.Environ(), "PATH="+d+"/bin:"+os.Getenv("PATH"), "HOME="+d, "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		"HPANEL_UPDATE_BRANCH=other") // must not matter
	run := func(dir, name string, args ...string) string {
		t.Helper()
		c := exec.Command(name, args...)
		c.Dir, c.Env = dir, env
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(d+"/bin/systemctl", "#!/bin/sh\nexit 0\n")
	write(d+"/bin/curl", "#!/bin/sh\nexit 0\n")
	write(d+"/etc/install.args", "ARGS=()\n")

	src, err := os.ReadFile("update.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer("/opt/hpanel/src", d+"/src", "/etc/hpanel/", d+"/etc/",
		"/var/lib/hpanel-state", d+"/state", "/run/hpanel", d+"/hpanel", "/var/log/", d+"/").Replace(string(src))
	write(d+"/update.sh", script)

	up := d + "/up"
	write(up+"/install/install.sh", "#!/bin/sh\nexit 0\n")
	run(up, "git", "init", "-q", "-b", "main")
	run(up, "git", "add", ".")
	run(up, "git", "commit", "-qm", "first")
	run(d, "git", "clone", "-q", up, d+"/src")
	update := func() string {
		t.Helper()
		run(d, "bash", d+"/update.sh")
		b, err := os.ReadFile(d + "/state/update-status")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	head := func(ref string) string { return run(up, "git", "rev-parse", ref) }

	// A newer branch and a tag named main: nothing to install.
	run(up, "git", "checkout", "-qb", "other")
	run(up, "git", "commit", "-q", "--allow-empty", "-m", "work in progress")
	run(up, "git", "tag", "main")
	if st := update(); !strings.Contains(st, "message=la zi") || run(d+"/src", "git", "rev-parse", "HEAD") != head("refs/heads/main") {
		t.Fatalf("left main: %s", st)
	}

	// The pull request is merged: installed, named by its title.
	title := strings.Repeat("ăî", 70)
	run(up, "git", "checkout", "-q", "refs/heads/main")
	run(up, "git", "merge", "-q", "--no-ff", "other", "-m", "Merge pull request #7 from me/other", "-m", title)
	run(up, "git", "update-ref", "refs/heads/main", "HEAD")
	st := update()
	want := "message=actualizat din main, de la versiunea 1: " + strings.Repeat("ăî", 60) + "\n"
	if !strings.Contains(st, want) || !strings.Contains(st, "commit="+head("HEAD")[:12]+"\nnumber=3\n") {
		t.Fatalf("status %q, want %q", st, want)
	}

	// No title in the merge commit: the number, never the branch.
	run(up, "git", "commit", "-q", "--allow-empty", "-m", "Merge pull request #8 from me/other")
	run(up, "git", "update-ref", "refs/heads/main", "HEAD")
	if st := update(); !strings.HasSuffix(st, ": PR #8\n") {
		t.Fatalf("status %q", st)
	}

	// main moves while the installer runs: installed by the same run.
	write(up+"/install/install.sh", "#!/bin/sh\n[ -e "+d+"/moved ] && exit 0\ntouch "+d+"/moved\ncd "+up+
		" && git commit -q --allow-empty -m late && git update-ref refs/heads/main HEAD\n")
	write(up+"/install/update.sh", script)
	run(up, "git", "add", ".")
	run(up, "git", "commit", "-qm", "early")
	run(up, "git", "update-ref", "refs/heads/main", "HEAD")
	if st := update(); !strings.HasSuffix(st, ": late\n") || run(d+"/src", "git", "rev-parse", "HEAD") != head("refs/heads/main") {
		t.Fatalf("commit made during the update not installed: %q", st)
	}
}
