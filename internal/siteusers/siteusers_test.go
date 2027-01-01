package siteusers

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUserName(t *testing.T) {
	if UserName("shop_ro") != "hp_shop_ro" {
		t.Fatal(UserName("shop_ro"))
	}
	long := UserName(strings.Repeat("a", 60))
	if len(long) != 32 || !ValidUser(long) || long == UserName(strings.Repeat("a", 61)) {
		t.Fatalf("long name %q", long)
	}
}

func TestValidate(t *testing.T) {
	good := Request{Op: "create", Domain: "shop.ro", Slug: "shop_ro"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []Request{
		{Op: "exec", Domain: "shop.ro", Slug: "shop_ro"},
		{Op: "create", Domain: "../etc", Slug: "x"},
		{Op: "create", Domain: "shop.ro/..", Slug: "x"},
		{Op: "create", Domain: "localhost", Slug: "x"},
		{Op: "create", Domain: "shop.ro", Slug: "root;id"},
		{Op: "create", Domain: "shop.ro", Slug: "-r"},
	} {
		if r.Validate() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}

// TestApplyReal creates and deletes a real user; it needs root and the
// shadow tools, so it only runs where they are available.
func TestApplyReal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, b := range []string{"useradd", "userdel", "setfacl", "getfacl"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " missing")
		}
	}
	d := t.TempDir()
	os.Chmod(filepath.Dir(d), 0o755) // the site's user must get through, like through /home
	os.Chmod(d, 0o755)
	root, legacy, spool := filepath.Join(d, "home"), filepath.Join(d, "home", "hpsites"), filepath.Join(d, "spool")
	os.MkdirAll(legacy, 0o755)
	os.MkdirAll(spool, 0o700)
	slug := fmt.Sprintf("t%d", time.Now().UnixNano()%1000000)
	domain := slug + ".test.ro"
	// A legacy site with a file PHP created and a symlink to a root file.
	os.MkdirAll(filepath.Join(legacy, domain, "public_html"), 0o775)
	os.WriteFile(filepath.Join(legacy, domain, "public_html", "index.php"), []byte("<?php"), 0o664)
	os.WriteFile(filepath.Join(d, "secret"), []byte("x"), 0o600)
	os.Symlink(filepath.Join(d, "secret"), filepath.Join(legacy, domain, "public_html", "link"))

	a := &Applier{Spool: spool, Result: filepath.Join(d, "result.json"), Root: root, Legacy: legacy, ResultGid: -1}
	c := &Client{Spool: spool, Result: a.Result, Root: root}
	if err := c.Submit(Request{Op: "create", Domain: domain, Slug: slug}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(spool, "zz.json"), []byte(`{"op":"create","domain":"x.ro","slug":"a;b"}`), 0o600)
	if err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { exec.Command("userdel", UserName(slug)).Run() })
	rs := readResults(a.Result)
	if len(rs) != 2 || rs[0].Error != "" || rs[1].Error == "" {
		t.Fatalf("results %+v", rs)
	}
	u, err := user.Lookup(UserName(slug))
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, domain)
	fi, err := os.Stat(home)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	if strconv.Itoa(int(st.Uid)) != u.Uid || fi.Mode().Perm()&0o007 != 0 || fi.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("home %v uid %d", fi.Mode(), st.Uid)
	}
	if _, err := os.Stat(filepath.Join(home, "public_html", "index.php")); err != nil {
		t.Fatal("legacy files not moved")
	}
	if _, err := os.Stat(filepath.Join(legacy, domain)); !os.IsNotExist(err) {
		t.Fatal("legacy dir left")
	}
	if fi, _ := os.Stat(filepath.Join(d, "secret")); fi.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("symlink target handed over")
	}
	out, _ := exec.Command("getfacl", "-p", filepath.Join(home, "public_html")).Output()
	if !strings.Contains(string(out), "default:user:"+UserName(slug)+":rwx") {
		t.Fatalf("acl:\n%s", out)
	}
	// Again: idempotent.
	c.Submit(Request{Op: "create", Domain: domain, Slug: slug})
	a.Apply()
	if rs := readResults(a.Result); rs[len(rs)-1].Error != "" {
		t.Fatal(rs[len(rs)-1].Error)
	}
	// A user with another home is refused.
	if err := a.Create(Request{Op: "create", Domain: "other.test.ro", Slug: slug}); err == nil || !strings.Contains(err.Error(), "alt director") {
		t.Fatalf("other home: %v", err)
	}

	// Files the site made private open for the panel only, never keys.
	a.PanelUser = "nobody"
	uid, _ := strconv.Atoi(u.Uid)
	for _, x := range []string{".ssh", "priv"} {
		os.Mkdir(filepath.Join(home, x), 0o700)
		os.WriteFile(filepath.Join(home, x, "f"), []byte("x"), 0o400)
		os.Symlink(filepath.Join(d, "secret"), filepath.Join(home, x, "link"))
		for _, y := range []string{"", "f", "link"} {
			os.Lchown(filepath.Join(home, x, y), uid, uid)
		}
		os.Chmod(filepath.Join(home, x), 0o700)
		os.Chmod(filepath.Join(home, x, "f"), 0o400)
	}
	// Made with mode 0755 by the site: the panel may read it, not empty it.
	pub := filepath.Join(home, "pub")
	os.Mkdir(pub, 0o755)
	os.Lchown(pub, uid, uid)
	if out, err := exec.Command("setfacl", "-m", "u:nobody:rwX,u:daemon:rX,m::rx", pub).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	// Closed to the site's user, like the database in a restored backup.
	restored := filepath.Join(home, "restore-1")
	os.Mkdir(restored, 0o700)
	exec.Command("setfacl", "-b", restored).Run()
	os.Chmod(restored, 0o700)
	c.Submit(Request{Op: "access", Domain: domain, Slug: slug})
	a.Apply()
	if rs := readResults(a.Result); rs[len(rs)-1].Error != "" || rs[len(rs)-1].Op != "access" {
		t.Fatalf("%+v", rs[len(rs)-1])
	}
	for f, want := range map[string]bool{"priv": true, "priv/f": true, ".ssh": false, ".ssh/f": false} {
		out, _ := exec.Command("getfacl", "-pc", filepath.Join(home, f)).Output()
		s := string(out)
		if got := strings.Contains(s, "\nuser:nobody:rw") && !strings.Contains(s, "#effective"); got != want {
			t.Errorf("%s: panel access %v\n%s", f, got, s)
		}
		if strings.Contains(s, "user:"+UserName(slug)+":rwx\nuser:nobody") {
			t.Errorf("%s opened for others:\n%s", f, s)
		}
	}
	out, _ = exec.Command("getfacl", "-pc", pub).Output()
	if s := string(out); !strings.Contains(s, "user:nobody:rwx\n") || !strings.Contains(s, "user:daemon:r-x\n") {
		t.Errorf("pub:\n%s", s)
	}
	if fi, _ := os.Stat(filepath.Join(d, "secret")); fi.Mode().Perm() != 0o600 {
		t.Fatal("symlink target changed")
	}

	c.Submit(Request{Op: "delete", Domain: domain, Slug: slug})
	if err := a.Apply(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatal("home kept")
	}
	if _, err := user.Lookup(UserName(slug)); err == nil {
		t.Fatal("user kept")
	}
	if _, err := os.Stat(filepath.Join(d, "secret")); err != nil {
		t.Fatal("symlink target deleted")
	}
}

// A request nobody answered must not be done later, behind the panel's back.
func TestCreateTimeoutWithdraws(t *testing.T) {
	d := t.TempDir()
	c := &Client{Spool: filepath.Join(d, "spool"), Result: filepath.Join(d, "r.json"), Root: filepath.Join(d, "home"), Wait: time.Millisecond}
	if err := os.Mkdir(c.Spool, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := c.Create("a.ro", "a_ro"); err == nil {
		t.Fatal("no error without root's half")
	}
	if l, _ := os.ReadDir(c.Spool); len(l) != 0 {
		t.Fatalf("request left: %v", l)
	}
}

// The directory exists before the panel may write in it: Create returns only
// once root has said that it is done.
func TestCreateWaitsForTheAnswer(t *testing.T) {
	d := t.TempDir()
	c := &Client{Spool: filepath.Join(d, "spool"), Result: filepath.Join(d, "r.json"), Root: d, Wait: 10 * time.Second}
	if err := os.Mkdir(c.Spool, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(d, "a.ro"), 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Create("a.ro", "a_ro") }()
	select {
	case err := <-done:
		t.Fatalf("did not wait: %v", err)
	case <-time.After(700 * time.Millisecond):
	}
	a := &Applier{Result: c.Result, ResultGid: -1}
	if err := a.save([]Result{{Time: time.Now(), Op: "create", Domain: "a.ro"}}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
