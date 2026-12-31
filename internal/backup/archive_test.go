package backup

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/files"
)

func TestDue(t *testing.T) {
	cases := map[string][]time.Weekday{
		"daily":  {0, 1, 2, 3, 4, 5, 6},
		"odd":    {time.Monday, time.Wednesday, time.Friday},
		"even":   {time.Tuesday, time.Thursday, time.Saturday},
		"weekly": {time.Sunday},
	}
	for sch, days := range cases {
		want := map[time.Weekday]bool{}
		for _, d := range days {
			want[d] = true
		}
		for d := time.Sunday; d <= time.Saturday; d++ {
			if Due(sch, d) != want[d] {
				t.Errorf("%s %v", sch, d)
			}
		}
	}
	if DefaultKeep("daily") != 3 || DefaultKeep("odd") != 5 || DefaultKeep("weekly") != 7 || DefaultKeep("x") != 0 {
		t.Fatal("default keep")
	}
}

func TestArchive(t *testing.T) {
	d := t.TempDir()
	site := filepath.Join(d, "site")
	for _, p := range []string{"public_html/a/index.php", "tmp/big", "logs/x.log", "backup/old.tar.gz", "restore-1/f", "data/y"} {
		os.MkdirAll(filepath.Join(site, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(site, p), []byte(p), 0o644)
	}
	os.Symlink("/etc/passwd", filepath.Join(site, "public_html", "pw"))
	dumps := filepath.Join(d, "dumps")
	os.MkdirAll(dumps, 0o700)
	os.WriteFile(filepath.Join(dumps, "db.sql"), []byte("sql"), 0o600)
	out := filepath.Join(site, "backup")
	for i, ts := range []string{"20261201-030000", "20261202-030000", "20261203-030000"} {
		tm, _ := time.ParseInLocation("20060102-150405", ts, time.Local)
		if _, err := WriteArchive(filepath.Join(out, ArchiveName("x.ro", tm)), site, []string{"tmp", "logs", "backup", "restore-*"}, dumps); err != nil {
			t.Fatal(i, err)
		}
	}
	list, err := Archives(out)
	if err != nil || len(list) != 3 || list[0].ID != "x.ro-20261203-030000.tar.gz" || list[0].Time.Day() != 3 {
		t.Fatalf("%v %v", list, err)
	}
	f, _ := os.Open(filepath.Join(out, list[0].ID))
	gz, _ := gzip.NewReader(f)
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	f.Close()
	sort.Strings(names)
	want := []string{"databases/db.sql", "files/data/", "files/data/y", "files/public_html/", "files/public_html/a/", "files/public_html/a/index.php"}
	if len(names) != len(want) {
		t.Fatalf("%v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("%v", names)
		}
	}
	if n, _ := PruneArchives(out, 1); n != 2 {
		t.Fatal("prune")
	}
	if l, _ := Archives(out); len(l) != 1 || l[0].ID != "x.ro-20261203-030000.tar.gz" {
		t.Fatal(l)
	}
	if !ValidArchive("x.ro-20261203-030000.tar.gz") || ValidArchive("../a-20261203-030000.tar.gz") || ValidArchive("old.tar.gz") {
		t.Fatal("ValidArchive")
	}
	if !DiskLow(d, 1<<62) {
		t.Fatal("expected low with huge minimum")
	}
}

// A moved secret's link survives backup and restore; other links do not.
func TestArchiveKeepsSecretLinks(t *testing.T) {
	site := t.TempDir()
	for _, d := range []string{"public_html/a", "private_html/din_public/a", "restore"} {
		os.MkdirAll(filepath.Join(site, d), 0o755)
	}
	os.WriteFile(filepath.Join(site, "private_html/din_public/a/.env"), []byte("K=1"), 0o600)
	os.Symlink(files.LinkTarget("a/.env"), filepath.Join(site, "public_html/a/.env"))
	os.Symlink("/etc/passwd", filepath.Join(site, "public_html/pw"))
	os.MkdirAll(filepath.Join(site, "opencloud/data/n/b"), 0o755)
	os.Symlink("../b", filepath.Join(site, "opencloud/data/n/b/dir"))
	if _, err := WriteArchive(filepath.Join(site, "x.tar.gz"), site, []string{"restore", "*.gz", ".partial-*"}, ""); err != nil {
		t.Fatal(err)
	}
	fm, err := files.Open(site)
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	if _, err := fm.Extract("x.tar.gz", "restore"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(site, "restore/files/public_html/a/.env")); err != nil || string(b) != "K=1" {
		t.Fatal("link not restored", err)
	}
	if _, err := os.Lstat(filepath.Join(site, "restore/files/public_html/pw")); err == nil {
		t.Fatal("foreign link restored")
	}
	if to, err := os.Readlink(filepath.Join(site, "restore/files/opencloud/data/n/b/dir")); err != nil || to != "../b" {
		t.Fatal("OpenCloud's link not restored", err)
	}
	// Backup of public_html alone (before a Git deploy).
	if _, err := WriteArchive(filepath.Join(site, "y.tar.gz"), filepath.Join(site, "public_html"), nil, ""); err != nil {
		t.Fatal(err)
	}
}
