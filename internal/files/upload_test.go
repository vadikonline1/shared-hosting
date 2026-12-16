package files

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newFM(t *testing.T) (*FM, string) {
	d := t.TempDir()
	for _, s := range []string{"public_html", "tmp", "logs"} {
		os.Mkdir(filepath.Join(d, s), 0o775)
	}
	fm, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fm.Close() })
	return fm, d
}

func TestUploadAllowed(t *testing.T) {
	for dir, ok := range map[string]bool{".": false, "/": false, "logs": false, "backup": false, "tmp": true, "tmp/a": true,
		"public_html": true, "public_html/x/y": true, "../public_html": true, "public_htmlx": false, "app": true} {
		if UploadAllowed(dir) != ok {
			t.Errorf("%q: want %v", dir, ok)
		}
	}
}

func TestExtractZip(t *testing.T) {
	fm, d := newFM(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{"index.php": "<?php echo 1;", "css/a.css": "a{}", "../../evil.txt": "x", "/abs.txt": "y"} {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	// A symlink entry must be skipped.
	h := &zip.FileHeader{Name: "link"}
	h.SetMode(os.ModeSymlink | 0o777)
	w, _ := zw.CreateHeader(h)
	w.Write([]byte("/etc/passwd"))
	zw.Close()
	p, err := fm.Stage("site.zip", &buf)
	if err != nil {
		t.Fatal(err)
	}
	n, err := fm.Extract(p, "public_html")
	if err != nil || n != 4 {
		t.Fatalf("extract: %d %v", n, err)
	}
	for _, f := range []string{"public_html/index.php", "public_html/css/a.css", "public_html/evil.txt", "public_html/abs.txt"} {
		if _, err := os.Stat(filepath.Join(d, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if _, err := os.Lstat(filepath.Join(d, "public_html/link")); err == nil {
		t.Error("symlink extracted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(d), "evil.txt")); err == nil {
		t.Error("zip slip")
	}
	if err := fm.Place(p, "tmp", "site.zip"); err != nil {
		t.Fatal(err)
	}
}

func TestExtractTarGz(t *testing.T) {
	fm, d := newFM(t)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "dir/", Typeflag: tar.TypeDir, Mode: 0o755})
	tw.WriteHeader(&tar.Header{Name: "dir/run.sh", Typeflag: tar.TypeReg, Mode: 0o755, Size: 3})
	tw.Write([]byte("abc"))
	tw.WriteHeader(&tar.Header{Name: "dir/l", Typeflag: tar.TypeSymlink, Linkname: "/etc"})
	tw.Close()
	gz.Close()
	p, _ := fm.Stage("a.tar.gz", &buf)
	if n, err := fm.Extract(p, "public_html/sub"); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	st, err := os.Stat(filepath.Join(d, "public_html/sub/dir/run.sh"))
	if err != nil || st.Mode().Perm()&0o100 == 0 {
		t.Fatalf("exec bit: %v %v", st, err)
	}
	if _, err := os.Lstat(filepath.Join(d, "public_html/sub/dir/l")); err == nil {
		t.Error("symlink extracted")
	}
}

func TestCleanTmp(t *testing.T) {
	fm, d := newFM(t)
	old := time.Now().Add(-80 * time.Hour)
	os.MkdirAll(filepath.Join(d, "tmp/.uploads"), 0o770)
	for _, f := range []string{"tmp/old.zip", "tmp/.uploads/x", "tmp/new.txt", "public_html/old.php"} {
		os.WriteFile(filepath.Join(d, f), []byte("x"), 0o664)
	}
	for _, f := range []string{"tmp/old.zip", "tmp/.uploads/x", "public_html/old.php", "tmp/.uploads"} {
		os.Chtimes(filepath.Join(d, f), old, old)
	}
	n, err := fm.CleanTmp(72*time.Hour, time.Now())
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	for f, want := range map[string]bool{"tmp/old.zip": false, "tmp/.uploads": false, "tmp/new.txt": true, "public_html/old.php": true, "tmp": true} {
		_, err := os.Stat(filepath.Join(d, f))
		if (err == nil) != want {
			t.Errorf("%s exists=%v", f, err == nil)
		}
	}
}
