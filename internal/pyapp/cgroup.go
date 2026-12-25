package pyapp

import (
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// cgroups gives every application its own cgroup below the service's
// (Delegate=yes), for memory and process limits and to end all of its
// processes. All methods work on nil: without cgroup v2 there are no such
// limits and the process group is used to stop the application.
type cgroups struct{ dir string }

func newCgroups() *cgroups {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		p, ok := strings.CutPrefix(l, "0::")
		if !ok || p == "/" || !strings.HasSuffix(p, ".service") {
			continue
		}
		return cgroupsAt(filepath.Join("/sys/fs/cgroup", p))
	}
	return nil
}

func cgroupsAt(dir string) *cgroups {
	// A cgroup with processes cannot hand controllers down: move first.
	own := filepath.Join(dir, "daemon")
	if err := os.Mkdir(own, 0o755); err != nil && !os.IsExist(err) {
		return nil
	}
	if err := put(own, "cgroup.procs", strconv.Itoa(os.Getpid())); err != nil {
		log.Printf("python: cgroup: %v", err)
		return nil
	}
	if err := put(dir, "cgroup.subtree_control", "+memory +pids"); err != nil {
		log.Printf("python: cgroup: %v", err)
		return nil
	}
	return &cgroups{dir}
}

func put(dir, name, v string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644)
}

type cgroup struct {
	dir string
	f   *os.File
}

func (c *cgroups) open(name string, memory int64, pids int) *cgroup {
	if c == nil {
		return nil
	}
	dir := filepath.Join(c.dir, name)
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
		log.Printf("python: cgroup %s: %v", name, err)
		return nil
	}
	for k, v := range map[string]string{"memory.max": strconv.FormatInt(memory, 10), "memory.swap.max": "0", "pids.max": strconv.Itoa(pids)} {
		if err := put(dir, k, v); err != nil && !os.IsNotExist(err) {
			log.Printf("python: cgroup %s: %v", name, err)
		}
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	return &cgroup{dir, f}
}

func (g *cgroup) attach(a *syscall.SysProcAttr) {
	if g != nil {
		a.UseCgroupFD, a.CgroupFD = true, int(g.f.Fd())
	}
}

func (g *cgroup) kill() {
	if g != nil {
		_ = put(g.dir, "cgroup.kill", "1")
	}
}

func (g *cgroup) close() {
	if g == nil {
		return
	}
	g.f.Close()
	for i := 0; i < 20 && os.Remove(g.dir) != nil; i++ {
		time.Sleep(50 * time.Millisecond) // the last processes are ending
	}
}
