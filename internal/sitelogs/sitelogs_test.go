package sitelogs

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 31, 12, 0, 0, 0, time.Local)

func site(t *testing.T) (string, *Dir) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return root, d
}

func put(t *testing.T, root, name, text string, age time.Duration) {
	t.Helper()
	p := filepath.Join(root, "logs", name)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, root string) string {
	t.Helper()
	es, err := os.ReadDir(filepath.Join(root, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

func numbered(from, to int) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	return b.String()
}

func get(t *testing.T, d *Dir, name string) string {
	t.Helper()
	r, size, _, err := d.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil || size >= 0 && int64(len(b)) != size {
		t.Fatalf("%d bytes of %d: %v", len(b), size, err)
	}
	return string(b)
}

var policy = Policy{MaxSize: 1000, Keep: 30 * 24 * time.Hour, MaxTotal: 1 << 20}

func TestRotate(t *testing.T) {
	root, d := site(t)
	put(t, root, "access.log", numbered(1, 500), 0)
	put(t, root, "sub.x.ro-access.log", "small\n", 0)
	put(t, root, "error.log", "", 0)
	put(t, root, "notes.txt", numbered(1, 500), 0)
	put(t, root, "my.log", numbered(1, 500), 0)
	put(t, root, "access.log.2026_12_30", "yesterday\n", 20*time.Hour)
	put(t, root, "access.log.2026_12_29.01", "older\n", 40*time.Hour)
	put(t, root, "access.log.2026_10_01", "too old\n", 90*24*time.Hour)

	if err := d.Rotate(policy, false, now); err != nil {
		t.Fatal(err)
	}
	want := "access.log.2026_12_29.01.gz access.log.2026_12_30.gz access.log.2026_12_31 error.log my.log notes.txt sub.x.ro-access.log"
	if got := names(t, root); got != want {
		t.Fatalf("by size:\n%s\n%s", got, want)
	}
	if get(t, d, "access.log.2026_12_30.gz") != "yesterday\n" || get(t, d, "access.log.2026_12_31") != numbered(1, 500) {
		t.Fatal("content")
	}
	if fi, _ := os.Stat(filepath.Join(root, "logs", "access.log.2026_12_30.gz")); !fi.ModTime().Equal(now.Add(-20 * time.Hour)) {
		t.Fatal("the archive looks new")
	}

	// Daily: every log with something in it, named after yesterday.
	put(t, root, "access.log", "after\n", 0)
	if err := d.Rotate(policy, true, now); err != nil {
		t.Fatal(err)
	}
	got := names(t, root)
	for _, w := range []string{"access.log.2026_12_30.01", "sub.x.ro-access.log.2026_12_30", "error.log"} {
		if !strings.Contains(" "+got+" ", " "+w+" ") {
			t.Errorf("no %s in %s", w, got)
		}
	}
	if get(t, d, "access.log.2026_12_30.gz") != "yesterday\n" {
		t.Fatal("an archive was overwritten")
	}
}

func TestDownloadName(t *testing.T) {
	for in, want := range map[string]string{"access.log": "access.log", "error.log.2026_12_31": "error-2026_12_31.log",
		"sub.x.ro-access.log.2026_12_31.01.gz": "sub.x.ro-access-2026_12_31.01.log"} {
		if f, _, ok := parse(in); !ok || f.Plain() != want {
			t.Errorf("%s: %s", in, f.Plain())
		}
	}
}

func TestTotalLimit(t *testing.T) {
	root, d := site(t)
	for i := 1; i <= 5; i++ {
		put(t, root, fmt.Sprintf("access.log.2026_12_%02d", 20+i), strings.Repeat("x", 400), time.Minute)
	}
	p := policy
	p.MaxTotal = 1000
	if err := d.Rotate(p, false, now); err != nil {
		t.Fatal(err)
	}
	if got := names(t, root); got != "access.log.2026_12_24 access.log.2026_12_25" {
		t.Fatal(got)
	}
}

// tail is what the page shows when it opens.
func (d *Dir) tail(base string, n int) string { return d.Follow(base, "", n).Text }

func TestFollow(t *testing.T) {
	root, d := site(t)
	add := func(s string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(root, "logs", "access.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	var pos string
	next := func(text string, reset bool) {
		t.Helper()
		c := d.Follow("access.log", pos, 3)
		if c.Text != text || c.Reset != reset {
			t.Fatalf("%+v, want %q %v", c, text, reset)
		}
		pos = c.Pos
	}
	next("", true) // no log yet
	next("", false)
	add(numbered(1, 5))
	next("line 3\nline 4\nline 5", true)
	next("", false)
	add(numbered(6, 7))
	next("line 6\nline 7", false)
	add(numbered(8, 20))
	next("line 18\nline 19\nline 20", false)
	add("li") // a line not written to its end
	next("li", false)
	next("", false)
	add("ne 21\n")
	next("line 19\nline 20\nline 21", true)

	// Rotated: what was written at the end of the old file is not lost.
	add(numbered(22, 22))
	if err := d.Rotate(Policy{MaxSize: 1, Keep: time.Hour, MaxTotal: 1 << 20}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	next("line 20\nline 21\nline 22", true)
	add(numbered(23, 23))
	next("line 21\nline 22\nline 23", true)
	add(numbered(24, 24))
	next("line 24", false)

	os.Truncate(filepath.Join(root, "logs", "access.log"), 0)
	next("line 20\nline 21\nline 22", true)
	for _, bad := range []string{"x", "1-2", "-1--5", pos + "9", strings.Split(pos, "-")[0] + "--1", "99999999999999999999-0"} {
		if c := d.Follow("access.log", bad, 3); !c.Reset || c.Pos != pos {
			t.Errorf("%q: %+v", bad, c)
		}
	}
	add(strings.Repeat("x", tailMax) + "\n" + numbered(1, 1)) // too much since last time
	next("line 20\nline 21\nline 22\nline 1"[len("line 20\n"):], true)
}

func TestTail(t *testing.T) {
	root, d := site(t)
	put(t, root, "access.log", numbered(301, 350), 0)
	put(t, root, "access.log.2026_12_30", numbered(1, 300), time.Hour)
	if got := d.tail("access.log", 100); got+"\n" != numbered(251, 350) {
		t.Fatalf("%q", got)
	}
	if got := d.tail("access.log", 10); got+"\n" != numbered(341, 350) {
		t.Fatalf("%q", got)
	}
	if d.tail("cron.log", 10) != "" {
		t.Fatal("missing log")
	}

	// A big log with long lines costs a bounded amount.
	put(t, root, "error.log", strings.Repeat(strings.Repeat("ă", 5000)+"\n", 2000), 0)
	got := d.tail("error.log", 500)
	if n := len(strings.Split(got, "\n")); len(got) > tailMax || n < 20 || strings.Contains(got, "\ufffd") {
		t.Fatalf("%d bytes, %d lines", len(got), n)
	}
}

func TestLinksAndPipes(t *testing.T) {
	root, d := site(t)
	secret := filepath.Join(t.TempDir(), "panel.db")
	os.WriteFile(secret, []byte("secret\n"), 0o600)
	logs := filepath.Join(root, "logs")
	os.Symlink(secret, filepath.Join(logs, "access.log"))
	os.Symlink(secret, filepath.Join(logs, "access.log.2026_12_30"))
	if err := syscall.Mkfifo(filepath.Join(logs, "error.log"), 0o644); err != nil {
		t.Skip(err)
	}
	_, old, _ := d.List()
	if len(old) != 0 || d.tail("access.log", 10) != "" || d.tail("error.log", 10) != "" {
		t.Fatal("followed")
	}
	for _, n := range []string{"access.log", "access.log.2026_12_30", "error.log", "../public_html/index.php", "notes.txt", "", "."} {
		if r, _, _, err := d.Get(n); err == nil {
			r.Close()
			t.Errorf("%q opened", n)
		}
	}
	if err := d.Rotate(policy, true, now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "secret\n" {
		t.Fatal("changed")
	}

	// logs/ itself as a link out of the site.
	other := t.TempDir()
	os.Symlink(filepath.Dir(secret), filepath.Join(other, "logs"))
	if d, err := Open(other); err == nil {
		d.Close()
		t.Fatal("logs/ outside the site")
	}
}

// Against a real web server: HPANEL_LOGS_SITE is a site directory whose access.log is being written.
func TestLive(t *testing.T) {
	root := os.Getenv("HPANEL_LOGS_SITE")
	if root == "" {
		t.Skip("HPANEL_LOGS_SITE")
	}
	d, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for i := 0; i < 20; i++ {
		if err := d.Rotate(Policy{MaxSize: 100 << 10, Keep: time.Hour, MaxTotal: 1 << 30}, i%5 == 0, time.Now()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
