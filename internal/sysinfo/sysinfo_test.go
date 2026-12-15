package sysinfo

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRead(t *testing.T) {
	d := t.TempDir()
	write := func(name, s string) {
		p := filepath.Join(d, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/loadavg", "0.50 0.25 0.10 1/100 1234\n")
	write("proc/uptime", "93780.55 1000.00\n")
	write("proc/sys/kernel/osrelease", "6.1.0-test\n")
	write("proc/meminfo", "MemTotal:        4000000 kB\nMemFree:  100 kB\nMemAvailable:    1000000 kB\nSwapTotal: 2000 kB\nSwapFree: 1500 kB\n")
	write("etc/os-release", "NAME=\"Rocky Linux\"\nPRETTY_NAME=\"Rocky Linux 10.3 (Red Quartz)\"\n")
	i := Reader{Proc: filepath.Join(d, "proc"), Etc: filepath.Join(d, "etc"), Disk: d}.Read()
	if i.Load1 != 0.5 || i.Load15 != 0.1 || i.Kernel != "6.1.0-test" || i.OS != "Rocky Linux 10.3 (Red Quartz)" {
		t.Fatalf("got %+v", i)
	}
	if i.MemTotal != 4000000*1024 || i.MemPct() != 75 || i.SwapPct() != 25 {
		t.Fatalf("mem %+v %d", i, i.MemPct())
	}
	if i.DiskTotal == 0 || i.DiskPct() < 0 || i.DiskPct() > 100 {
		t.Fatalf("disk %+v", i)
	}
	if got := Uptime(i.Uptime); got != "1 zi 2 h 3 min" {
		t.Fatalf("uptime %q", got)
	}
	if (Info{Load1: 9, CPUs: 2}).LoadPct() != 100 {
		t.Fatal("load cap")
	}
	if Uptime(0) != "—" || Uptime(5*time.Minute) != "5 min" {
		t.Fatal("uptime edge")
	}
}

func TestReadMissing(t *testing.T) {
	i := Reader{Proc: "/nonexistent", Etc: "/nonexistent", Disk: "/nonexistent"}.Read()
	if i.MemTotal != 0 || i.MemPct() != 0 || i.CPUs == 0 {
		t.Fatalf("got %+v", i)
	}
}
