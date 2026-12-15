package cron

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.Parse("2006-01-02 15:04", s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestSchedule(t *testing.T) {
	cases := []struct {
		expr string
		when string
		due  bool
	}{
		{"* * * * *", "2026-12-15 10:07", true},
		{"*/15 * * * *", "2026-12-15 10:30", true},
		{"*/15 * * * *", "2026-12-15 10:31", false},
		{"0 3 * * *", "2026-12-15 03:00", true},
		{"0 3 * * *", "2026-12-15 04:00", false},
		{"30 2 1 * *", "2026-12-01 02:30", true},
		{"0 9 * * 1-5", "2026-12-14 09:00", true},  // Monday
		{"0 9 * * 1-5", "2026-12-13 09:00", false}, // Sunday
		{"0 0 * * 7", "2026-12-13 00:00", true},    // 7 = Sunday
		{"0 0 13 * 5", "2026-12-13 00:00", true},   // dom OR dow
		{"@daily", "2026-12-15 00:00", true},
		{"5,10-12/2 * * * *", "2026-12-15 10:12", true},
		{"5,10-12/2 * * * *", "2026-12-15 10:11", false},
	}
	for _, c := range cases {
		s, err := Parse(c.expr)
		if err != nil {
			t.Fatalf("%q: %v", c.expr, err)
		}
		if got := s.Due(at(c.when)); got != c.due {
			t.Errorf("%q at %s = %v, want %v", c.expr, c.when, got, c.due)
		}
	}
	for _, bad := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "a * * * *", "5-1 * * * *", "* * 0 * *"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

func TestRunAndJail(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "a.ro")
	os.MkdirAll(filepath.Join(site, "logs"), 0o755)
	os.MkdirAll(filepath.Join(site, "tmp"), 0o755)
	Run(context.Background(), Job{ID: 1, Site: "a.ro", Dir: site, Command: "echo salut; pwd"}, "", time.Now())
	b, _ := os.ReadFile(filepath.Join(site, "logs", "cron.log"))
	if !strings.Contains(string(b), "salut") || !strings.Contains(string(b), site) || !strings.Contains(string(b), "→ ok") {
		t.Fatalf("log = %s", b)
	}
	Run(context.Background(), Job{ID: 2, Site: "a.ro", Dir: site, Command: "exit 3"}, "", time.Now())
	b, _ = os.ReadFile(filepath.Join(site, "logs", "cron.log"))
	if !strings.Contains(string(b), "exit status 3") {
		t.Fatalf("failure not logged: %s", b)
	}
	if insideRoot(root, "/etc") || insideRoot(root, root) || !insideRoot(root, site) || insideRoot(root, filepath.Join(site, "x")) {
		t.Fatal("insideRoot wrong")
	}
}
