package dnszone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	manifestName = "zones.json"
	maxZones     = 5000
	maxZoneFile  = 4 << 20
)

type manifest struct {
	Zones []string `json:"zones"`
}

// Writer is the panel side: it writes the zone files into Dir and touches
// Trigger (watched by hpanel-dns-apply.path).
type Writer struct {
	Dir     string
	Trigger string
}

// Write replaces the set of served zones.
func (w *Writer) Write(zones []Zone) error {
	if err := os.MkdirAll(w.Dir, 0o750); err != nil {
		return err
	}
	var m manifest
	keep := map[string]bool{manifestName: true}
	for _, z := range zones {
		if !ValidOrigin(z.Origin) {
			return fmt.Errorf("zonă invalidă: %q", z.Origin)
		}
		name := z.Origin + ".zone"
		if err := writeAtomic(filepath.Join(w.Dir, name), Render(z), 0o640); err != nil {
			return err
		}
		keep[name] = true
		m.Zones = append(m.Zones, z.Origin)
	}
	slices.Sort(m.Zones)
	b, _ := json.Marshal(m)
	if err := writeAtomic(filepath.Join(w.Dir, manifestName), b, 0o640); err != nil {
		return err
	}
	ents, _ := os.ReadDir(w.Dir)
	for _, e := range ents {
		if !keep[e.Name()] && strings.HasSuffix(e.Name(), ".zone") {
			_ = os.Remove(filepath.Join(w.Dir, e.Name()))
		}
	}
	if w.Trigger == "" {
		return nil
	}
	return os.WriteFile(w.Trigger, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o640)
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readSafe reads a regular file without following symlinks (root reading
// a directory the panel owns).
func readSafe(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s nu e un fișier obișnuit", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s e prea mare", path)
	}
	return b, nil
}

// Status is what root last did, for the panel page.
type Status struct {
	Time  time.Time         `json:"time"`
	Zones map[string]string `json:"zones"` // origin -> "ok" or the error
	Error string            `json:"error,omitempty"`
}

// ReadStatus reads the root-written status (zero value if missing).
func ReadStatus(path string) Status {
	var s Status
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// Applier is the root side.
type Applier struct {
	Src       string // the panel's directory
	Dst       string // BIND's directory for hpanel zones
	Gid       int    // group that reads Dst (bind/named); -1 = unchanged
	Status    string // status file for the panel
	StatusGid int    // group of the status file (hpanel)
	// CheckZone and CheckConf run named-checkzone / named-checkconf.
	CheckZone func(ctx context.Context, origin, path string) error
	CheckConf func(ctx context.Context) error
	Reload    func(ctx context.Context) error
}

// Commands returns the checks and reload with the real BIND tools.
func Commands() (checkZone func(context.Context, string, string) error, checkConf, reload func(context.Context) error) {
	run := func(ctx context.Context, name string, args ...string) error {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if len(msg) > 400 {
				msg = msg[:400]
			}
			return fmt.Errorf("%s: %v %s", name, err, msg)
		}
		return nil
	}
	checkZone = func(ctx context.Context, origin, path string) error {
		return run(ctx, "named-checkzone", "-q", "-k", "fail", "-n", "fail", origin, path)
	}
	checkConf = func(ctx context.Context) error { return run(ctx, "named-checkconf") }
	reload = func(ctx context.Context) error { return run(ctx, "systemctl", "try-reload-or-restart", "named") }
	return
}

// Apply installs the zones the panel wrote. A zone that fails the check
// keeps its previous copy (or is left out if new); if the configuration as
// a whole fails, the previous zones.conf is put back.
func (a *Applier) Apply(ctx context.Context) error {
	st := Status{Time: time.Now().UTC(), Zones: map[string]string{}}
	err := a.apply(ctx, &st)
	if err != nil {
		st.Error = err.Error()
	}
	if serr := a.writeStatus(st); serr != nil && err == nil {
		err = serr
	}
	return err
}

func (a *Applier) apply(ctx context.Context, st *Status) error {
	b, err := readSafe(filepath.Join(a.Src, manifestName), 1<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var m manifest
	if len(b) > 0 {
		if err := json.Unmarshal(b, &m); err != nil {
			return fmt.Errorf("zones.json: %w", err)
		}
	}
	if len(m.Zones) > maxZones {
		return errors.New("prea multe zone")
	}
	if err := os.MkdirAll(a.Dst, 0o750); err != nil {
		return err
	}
	_ = os.Chmod(a.Dst, 0o750)
	if a.Gid >= 0 {
		_ = os.Chown(a.Dst, 0, a.Gid)
	}
	var served []string
	seen := map[string]bool{}
	for _, origin := range m.Zones {
		if !ValidOrigin(origin) || seen[origin] {
			continue
		}
		seen[origin] = true
		dst := filepath.Join(a.Dst, origin+".zone")
		_, oldErr := os.Stat(dst)
		if err := a.installZone(ctx, origin, dst); err != nil {
			if oldErr == nil {
				st.Zones[origin] = err.Error() + " (rămâne versiunea anterioară)"
				served = append(served, origin)
			} else {
				st.Zones[origin] = err.Error()
			}
			continue
		}
		st.Zones[origin] = "ok"
		served = append(served, origin)
	}
	conf := filepath.Join(a.Dst, "zones.conf")
	prev, prevErr := os.ReadFile(conf)
	var buf bytes.Buffer
	buf.WriteString("// Generat de hpanel (dns-apply). Nu edita manual.\n")
	for _, o := range served {
		fmt.Fprintf(&buf, "zone %q { type master; file %q; allow-transfer { none; }; allow-update { none; }; };\n", o, filepath.Join(a.Dst, o+".zone"))
	}
	if err := a.writeOwned(conf, buf.Bytes()); err != nil {
		return err
	}
	if a.CheckConf != nil {
		if err := a.CheckConf(ctx); err != nil {
			if prevErr == nil {
				_ = a.writeOwned(conf, prev)
			}
			return err
		}
	}
	// Files of zones no longer served.
	ents, _ := os.ReadDir(a.Dst)
	for _, e := range ents {
		n := e.Name()
		if strings.HasSuffix(n, ".zone") && !slices.Contains(served, strings.TrimSuffix(n, ".zone")) {
			_ = os.Remove(filepath.Join(a.Dst, n))
		}
	}
	if a.Reload != nil {
		return a.Reload(ctx)
	}
	return nil
}

func (a *Applier) installZone(ctx context.Context, origin, dst string) error {
	b, err := readSafe(filepath.Join(a.Src, origin+".zone"), maxZoneFile)
	if err != nil {
		return err
	}
	tmp := filepath.Join(a.Dst, "."+origin+".zone.new")
	if err := a.writeOwned(tmp, b); err != nil {
		return err
	}
	if a.CheckZone != nil {
		if err := a.CheckZone(ctx, origin, tmp); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return os.Rename(tmp, dst)
}

func (a *Applier) writeOwned(path string, b []byte) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if a.Gid >= 0 {
		_ = os.Chown(tmp, 0, a.Gid)
	}
	return os.Rename(tmp, path)
}

func (a *Applier) writeStatus(st Status) error {
	if a.Status == "" {
		return nil
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := a.Status + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if a.StatusGid >= 0 {
		_ = os.Chown(tmp, 0, a.StatusGid)
	}
	return os.Rename(tmp, a.Status)
}
