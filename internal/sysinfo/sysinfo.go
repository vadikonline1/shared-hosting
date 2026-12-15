// Package sysinfo reads server resource usage (load, memory, disk, uptime)
// from /proc and statfs, for the dashboard. It needs no privileges.
package sysinfo

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Info is a snapshot of the server's resources. Zero values mean unknown.
type Info struct {
	Hostname  string
	OS        string
	Kernel    string
	CPUs      int
	Load1     float64
	Load5     float64
	Load15    float64
	MemTotal  uint64 // bytes
	MemUsed   uint64
	SwapTotal uint64
	SwapUsed  uint64
	DiskTotal uint64
	DiskUsed  uint64
	DiskPath  string
	Uptime    time.Duration
}

// LoadPct is the 1-minute load relative to the CPU count, capped at 100.
func (i Info) LoadPct() int { return pct(uint64(i.Load1*1000), uint64(i.CPUs)*1000) }

// MemPct is the share of memory in use.
func (i Info) MemPct() int { return pct(i.MemUsed, i.MemTotal) }

// SwapPct is the share of swap in use.
func (i Info) SwapPct() int { return pct(i.SwapUsed, i.SwapTotal) }

// DiskPct is the share of the disk in use.
func (i Info) DiskPct() int { return pct(i.DiskUsed, i.DiskTotal) }

func pct(used, total uint64) int {
	if total == 0 {
		return 0
	}
	p := int(used * 100 / total)
	if p > 100 {
		p = 100
	}
	return p
}

// Reader reads from a /proc tree (Proc, "/proc" by default) and measures
// the filesystem that holds Disk ("/" by default).
type Reader struct {
	Proc string
	Etc  string
	Disk string
}

// Read gathers what it can; missing sources leave fields empty.
func (r Reader) Read() Info {
	proc, etc, disk := r.Proc, r.Etc, r.Disk
	if proc == "" {
		proc = "/proc"
	}
	if etc == "" {
		etc = "/etc"
	}
	if disk == "" {
		disk = "/"
	}
	i := Info{CPUs: runtime.NumCPU(), DiskPath: disk}
	i.Hostname, _ = os.Hostname()
	if b, err := os.ReadFile(filepath.Join(proc, "loadavg")); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			i.Load1, _ = strconv.ParseFloat(f[0], 64)
			i.Load5, _ = strconv.ParseFloat(f[1], 64)
			i.Load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	if b, err := os.ReadFile(filepath.Join(proc, "uptime")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			s, _ := strconv.ParseFloat(f[0], 64)
			i.Uptime = time.Duration(s) * time.Second
		}
	}
	if b, err := os.ReadFile(filepath.Join(proc, "sys/kernel/osrelease")); err == nil {
		i.Kernel = strings.TrimSpace(string(b))
	}
	mem := meminfo(filepath.Join(proc, "meminfo"))
	i.MemTotal = mem["MemTotal"]
	if avail, ok := mem["MemAvailable"]; ok && avail <= i.MemTotal {
		i.MemUsed = i.MemTotal - avail
	}
	i.SwapTotal = mem["SwapTotal"]
	if free := mem["SwapFree"]; free <= i.SwapTotal {
		i.SwapUsed = i.SwapTotal - free
	}
	i.OS = osName(filepath.Join(etc, "os-release"))
	i.DiskTotal, i.DiskUsed = diskUsage(disk)
	return i
}

func meminfo(path string) map[string]uint64 {
	out := map[string]uint64{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) > 1 && fields[1] == "kB" {
			n *= 1024
		}
		out[k] = n
	}
	return out
}

func osName(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var name string
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			return v
		case "NAME":
			name = v
		}
	}
	return name
}

// Uptime formats a duration as days, hours and minutes, in Romanian.
func Uptime(d time.Duration) string {
	if d <= 0 {
		return "—"
	}
	days := int(d.Hours()) / 24
	h := int(d.Hours()) % 24
	m := int(d.Minutes()) % 60
	var parts []string
	if days > 0 {
		unit := "zile"
		if days == 1 {
			unit = "zi"
		}
		parts = append(parts, strconv.Itoa(days)+" "+unit)
	}
	if h > 0 || days > 0 {
		parts = append(parts, strconv.Itoa(h)+" h")
	}
	parts = append(parts, strconv.Itoa(m)+" min")
	return strings.Join(parts, " ")
}
