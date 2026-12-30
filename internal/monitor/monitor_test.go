package monitor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
)

func TestMonitor(t *testing.T) {
	var got []string
	info := sysinfo.Info{CPUs: 2, Load1: 0.5, MemTotal: 100, MemUsed: 50, DiskTotal: 100, DiskUsed: 50, DiskPath: "/"}
	svc := map[string]string{"lsws": "active", "mariadb": "active"}
	seen, daily := "", ""
	upd := map[string]string{}
	now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.Local)
	m := &Monitor{
		Read:     func() sysinfo.Info { return info },
		Services: func(context.Context) map[string]string { return svc },
		Update:   func() map[string]string { return upd },
		Notify:   func(s, b string) { got = append(got, s+": "+b) },
		Seen:     func() string { return seen }, MarkSeen: func(s string) { seen = s },
		Sites:     func(time.Time) string { return "Site-uri: 3" },
		DailySeen: func() string { return daily }, DailyMark: func(d string) { daily = d },
		SummaryHour: 9, Now: func() time.Time { return now },
	}
	ctx := context.Background()
	m.Check(ctx)
	if len(got) != 0 {
		t.Fatalf("alerts when healthy: %v", got)
	}
	// Service down: alert after 2 checks, once; recovery once.
	svc["mariadb"] = "failed"
	m.Check(ctx)
	if len(got) != 0 {
		t.Fatal("alert after a single check")
	}
	m.Check(ctx)
	m.Check(ctx)
	if len(got) != 1 || !strings.Contains(got[0], "mariadb e oprit") {
		t.Fatalf("service alert: %v", got)
	}
	svc["mariadb"] = "active"
	m.Check(ctx)
	if len(got) != 2 || !strings.Contains(got[1], "mariadb a repornit") {
		t.Fatalf("recovery: %v", got)
	}
	// Disk.
	info.DiskUsed = 95
	m.Check(ctx)
	m.Check(ctx)
	info.DiskUsed = 88 // between thresholds: no change
	m.Check(ctx)
	info.DiskUsed = 50
	m.Check(ctx)
	if len(got) != 4 || !strings.Contains(got[2], "Disc aproape plin") || !strings.Contains(got[3], "disc din nou OK") {
		t.Fatalf("disk: %v", got)
	}
	// Load: needs 5 checks.
	info.Load1 = 5
	for i := 0; i < 4; i++ {
		m.Check(ctx)
	}
	if len(got) != 4 {
		t.Fatal("load alert too early")
	}
	m.Check(ctx)
	if len(got) != 5 {
		t.Fatalf("load: %v", got)
	}
	info.Load1 = 0.2
	m.Check(ctx)
	// Update: notified once; "la zi" is silent.
	upd = map[string]string{"checked": "t1", "result": "ok", "message": "la zi (abc)"}
	m.Check(ctx)
	upd = map[string]string{"checked": "t2", "result": "ok", "message": "actualizat de la a (Merge pull request #61 from me/some-branch)", "commit": "b"}
	m.Check(ctx)
	m.Check(ctx)
	upd = map[string]string{"checked": "t3", "result": "rolled_back", "message": "x"}
	m.Check(ctx)
	n := len(got)
	if !strings.Contains(got[n-2], "Panel actualizat") || !strings.Contains(got[n-2], "de la a (main, PR #61) (commit b)") || !strings.Contains(got[n-1], "Actualizare eșuată") {
		t.Fatalf("update: %v", got)
	}
	// Daily summary at 9, once.
	now = now.Add(time.Hour)
	m.Check(ctx)
	m.Check(ctx)
	if c := strings.Count(strings.Join(got, "|"), "Raport zilnic"); c != 1 {
		t.Fatalf("daily summaries: %d", c)
	}
	if !strings.Contains(got[len(got)-1], "Site-uri: 3") {
		t.Fatalf("no sites part: %v", got[len(got)-1])
	}
	// Restarted in the same hour (an update): not sent again.
	again := *m
	again.lastDaily = ""
	again.Check(ctx)
	if c := strings.Count(strings.Join(got, "|"), "Raport zilnic"); c != 1 {
		t.Fatalf("daily summaries after a restart: %d", c)
	}
}

func TestParseShow(t *testing.T) {
	out := "Id=lsws.service\nActiveState=active\nUnitFileState=enabled\n\nId=rspamd.service\nActiveState=inactive\nUnitFileState=disabled\n\nId=exim.service\nActiveState=inactive\nUnitFileState=\n\nId=hpanel-ols-reload.path\nActiveState=failed\nUnitFileState=enabled\n"
	got := parseShow([]byte(out))
	if len(got) != 2 || got["lsws"] != "active" || got["hpanel-ols-reload.path"] != "failed" {
		t.Fatalf("%v", got)
	}
}
