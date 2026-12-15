package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setup(t *testing.T) (*FM, string, string) {
	base := t.TempDir()
	site := filepath.Join(base, "site")
	outside := filepath.Join(base, "secret.txt")
	os.MkdirAll(filepath.Join(site, "public_html"), 0o755)
	os.WriteFile(outside, []byte("secret"), 0o600)
	os.Symlink(outside, filepath.Join(site, "public_html", "evil"))
	fm, err := Open(site)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fm.Close() })
	return fm, site, outside
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{"": ".", "/": ".", "../../etc": "etc", "a/../../b": "b", `a\b`: "a/b", "/public_html/x": "public_html/x"} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestEscapesRefused(t *testing.T) {
	fm, _, outside := setup(t)
	if _, err := fm.ReadText("public_html/evil"); err == nil {
		t.Error("symlink outside the site was followed")
	}
	if err := fm.WriteText("public_html/evil", "x"); err == nil {
		t.Error("write through outside symlink allowed")
	}
	if b, _ := os.ReadFile(outside); string(b) != "secret" {
		t.Error("outside file modified")
	}
	if err := fm.Remove(""); err == nil {
		t.Error("removing site root allowed")
	}
	if err := fm.Upload("public_html", "../x.php", strings.NewReader("x")); err == nil {
		t.Error("upload with path in name allowed")
	}
}

func TestOps(t *testing.T) {
	fm, site, _ := setup(t)
	if err := fm.WriteText("public_html/index.php", "<?php echo 1;"); err != nil {
		t.Fatal(err)
	}
	if s, err := fm.ReadText("/public_html/index.php"); err != nil || s != "<?php echo 1;" {
		t.Fatalf("read back %q %v", s, err)
	}
	if err := fm.Mkdir("public_html/img"); err != nil {
		t.Fatal(err)
	}
	if err := fm.Upload("public_html/img", "a.txt", strings.NewReader("hi")); err != nil {
		t.Fatal(err)
	}
	if err := fm.Rename("public_html/img/a.txt", "public_html/b.txt"); err != nil {
		t.Fatal(err)
	}
	if err := fm.Chmod("public_html/b.txt", 0o4777); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(site, "public_html", "b.txt"))
	if fi.Mode()&os.ModeSetuid != 0 || fi.Mode().Perm() != 0o777 {
		t.Errorf("chmod mode = %v", fi.Mode())
	}
	list, err := fm.List("public_html")
	if err != nil || len(list) != 4 || !list[0].IsDir {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := fm.Remove("public_html/img"); err != nil {
		t.Fatal(err)
	}
}
