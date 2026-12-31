package files

import (
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testKey = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"

func TestSecretReason(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("-- MariaDB dump 10.19\n" + strings.Repeat("INSERT INTO x VALUES (1);\n", 9000)))
	zw.Close()
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{".env", "", true}, {".env.production", "", true}, {"prod.env", "", true}, {".ENV", "", true},
		{".env.example", "", false}, {".env.local.php", "", false}, {"config.env.js", "", false}, {"environment", "", false},
		{"wp-config.php", "", false}, {"wp-config.php.bak", "", true}, {"wp-config.php~", "", true}, {"config.php.1", "", true}, {"index.php.bak", "", false},
		{"site.key", testKey, true}, {"site.key", "not a key", false}, {"cacert.pem", "-----BEGIN CERTIFICATE-----", false},
		{"id_rsa", testKey, true}, {"id_rsa.pub", "ssh-rsa", false}, {"a.p12", "", true},
		{"firebase.json", `{"private_key": "-----BEGIN PRIVATE KEY-----\nx"}`, true}, {"manifest.json", `{"name":"x"}`, false},
		{"auth.json", `{"github-oauth":{}}`, true}, {".npmrc", "registry=x", false}, {".npmrc", "//r/:_authToken=x", true},
		{"backup.sql", "-- MySQL dump 10.13", true}, {"schema.sql", "CREATE TABLE x(id int);", false}, {"b.sql.gz", gz.String(), true},
		{".htpasswd", "a:b", false}, {"index.html", testKey, false},
	} {
		head := []byte(c.body)
		if len(head) > sniffBytes {
			head = head[:sniffBytes]
		}
		if got := SecretReason(c.name, func() []byte { return head }); (got != "") != c.want {
			t.Errorf("%s: %q, want secret=%v", c.name, got, c.want)
		}
	}
}

func put(t *testing.T, site, p, body string) {
	t.Helper()
	p = filepath.Join(site, p)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, site, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(site, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sweep(t *testing.T, fm *FM, keep func(string) bool) []Moved {
	t.Helper()
	m, err := fm.Sweep(keep, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSweep(t *testing.T) {
	site := t.TempDir()
	put(t, site, "public_html/.env", "A=1")
	put(t, site, "public_html/api/v1/.env", "B=1")
	put(t, site, "public_html/index.php", "<?php")
	put(t, site, "public_html/vendor/x/test.key", testKey)
	put(t, site, "public_html/left.env", "C=1")
	os.Symlink("/etc/passwd", filepath.Join(site, "public_html", "x.env"))
	fm, err := Open(site)
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	keep := func(rel string) bool { return rel == "left.env" }
	if m := sweep(t, fm, keep); len(m) != 2 {
		t.Fatalf("moved %+v", m)
	}
	// Same content by the old path, now through a link.
	if read(t, site, "public_html/.env") != "A=1" || read(t, site, "public_html/api/v1/.env") != "B=1" ||
		read(t, site, "private_html/din_public/api/v1/.env") != "B=1" {
		t.Fatal("content lost")
	}
	if !fm.MovedLink(".env") || !fm.MovedLink("api/v1/.env") {
		t.Fatal("no link left")
	}
	if m := sweep(t, fm, keep); len(m) != 0 {
		t.Fatalf("second round moved %+v", m)
	}

	// Writing by the old path changes the private file.
	if err := fm.WriteText("public_html/.env", "A=2"); err != nil || read(t, site, MovedDir+"/.env") != "A=2" {
		t.Fatal("write through the link", err)
	}
	// A new file over the link wins; the old one is kept.
	os.Remove(filepath.Join(site, "public_html/.env"))
	put(t, site, "public_html/.env", "A=3")
	m := sweep(t, fm, keep)
	if len(m) != 1 || m[0].Replaced == "" || read(t, site, "public_html/.env") != "A=3" || read(t, site, m[0].Replaced) != "A=2" {
		t.Fatalf("replace: %+v", m)
	}

	if err := fm.Unmove(".env"); err != nil || fm.MovedLink(".env") || read(t, site, "public_html/.env") != "A=3" {
		t.Fatal("unmove", err)
	}
	os.Remove(filepath.Join(site, "public_html/api/v1/.env"))
	if err := fm.Relink("api/v1/.env"); err != nil || read(t, site, "public_html/api/v1/.env") != "B=1" {
		t.Fatal("relink", err)
	}
	put(t, site, "public_html/x/.env", "real")
	put(t, site, MovedDir+"/x/.env", "old")
	if err := fm.Unmove("x/.env"); err == nil {
		t.Fatal("unmove overwrote a real file")
	}
	ents, _ := os.ReadDir(filepath.Join(site, "public_html"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".hpanel-link") {
			t.Fatal("temporary link left")
		}
	}
}

func TestIsMovedLink(t *testing.T) {
	for _, c := range []struct {
		p, to string
		want  bool
	}{
		{"public_html/.env", "../private_html/din_public/.env", true},
		{"restore-1/files/public_html/a/.env", "../../private_html/din_public/a/.env", true},
		{"public_html/a/.env", "../private_html/din_public/a/.env", false},
		{"public_html/.env", "../private_html/din_public/../../x", false},
		{"public_html/.env", "/etc/passwd", false},
		{"app/.env", "../private_html/din_public/.env", false},
	} {
		if got := IsMovedLink(c.p, c.to); got != c.want {
			t.Errorf("%s -> %s: %v", c.p, c.to, got)
		}
	}
}

func TestPreparePrivate(t *testing.T) {
	site := t.TempDir()
	fm, err := Open(site)
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	if err := fm.PreparePrivate(""); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(site, PrivateDir))
	if fi.Mode().Perm() != 0o770 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Skip("setfacl lipsește")
	}
	dir := filepath.Join(site, PrivateDir)
	if out, err := exec.Command("setfacl", "-m", "u:daemon:rx,d:u:daemon:rx", dir).CombinedOutput(); err != nil {
		t.Skipf("fără ACL: %s", out)
	}
	if err := fm.PreparePrivate("nobody"); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("getfacl", "-cp", dir).Output()
	if s := string(out); strings.Contains(s, "daemon") || !strings.Contains(s, "user:nobody:rwx") || !strings.Contains(s, "default:other::---") {
		t.Fatalf("acl:\n%s", s)
	}
	// A link in its place must never pass the change on to its target.
	os.Remove(dir)
	other := t.TempDir()
	os.Symlink(other, dir)
	if err := fm.PreparePrivate("nobody"); err == nil {
		t.Fatal("followed a link")
	}
}

func TestKeptLink(t *testing.T) {
	for _, c := range []struct {
		p, to string
		want  bool
	}{
		{"opencloud/data/storage/users/spaces/a/nodes/b/c", "../../../x/-e6bb", true},
		{"restore-1/files/opencloud/data/a/b", "../c.mpk", true},
		{"opencloud/data/a/b", "c", true},
		{"opencloud/data/a", "../config/opencloud.yaml", false},
		{"opencloud/data/a/b", "../../../x", false},
		{"opencloud/data/a/b", "c/../../../../x", false},
		{"opencloud/data/a/b", "..", false},
		{"opencloud/data/a/b", "/etc/passwd", false},
		{"public_html/data/a", "b", false},
	} {
		if got := KeptLink(c.p, c.to); got != c.want {
			t.Errorf("%s -> %s: %v", c.p, c.to, got)
		}
	}
}
