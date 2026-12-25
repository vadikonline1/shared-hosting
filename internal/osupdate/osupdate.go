// Package osupdate installs the security updates of the operating system.
//
// The panel (unprivileged) only writes two small files: the settings and a
// request ("install" or "reboot"). A root unit (hpanel-os-update.service,
// started by a timer and by a change of the request file) runs
// "hpanel os-update", which checks both again, runs the distribution's own
// tools and reports back in a file the panel can only read.
//
// Debian/Ubuntu: unattended-upgrade, limited to the security archives.
// Rocky/Alma/RHEL: dnf upgrade --security. On both, the packages from other
// repositories that face the Internet (OpenLiteSpeed, PHP, rspamd, Docker)
// are brought to their newest build, because those repositories do not mark
// security updates.
package osupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Settings is what the panel may choose.
type Settings struct {
	On     bool `json:"on"`
	Hour   int  `json:"hour"`   // local hour of the nightly run
	Reboot bool `json:"reboot"` // restart the server after a run that needs it
}

// Defaults are used until the administrator saves something.
func Defaults() Settings { return Settings{On: true, Hour: 4} }

func (s Settings) valid() bool { return s.Hour >= 0 && s.Hour <= 23 }

// Requests the panel can make.
const (
	Install = "install"
	Reboot  = "reboot"
)

// Paths of the files both halves share.
type Paths struct {
	Settings string // written by the panel
	Request  string // written by the panel, watched by systemd
	State    string // written by root
}

// NewPaths returns the standard layout.
func NewPaths(dataDir, stateDir string) Paths {
	return Paths{
		Settings: filepath.Join(dataDir, "run", "os-update.json"),
		Request:  filepath.Join(dataDir, "run", "os-update-request"),
		State:    filepath.Join(stateDir, "os-update.json"),
	}
}

// Change is one package that was updated.
type Change struct {
	Name string `json:"name"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// Run is the outcome of one update.
type Run struct {
	At      time.Time `json:"at"`
	OK      bool      `json:"ok"`
	Manual  bool      `json:"manual,omitempty"`
	Message string    `json:"message,omitempty"`
	Changes []Change  `json:"changes,omitempty"`
}

// State is what root reports.
type State struct {
	Since       time.Time `json:"since"`   // first time the unit ran
	Request     string    `json:"request"` // last request handled
	Running     bool      `json:"running"`
	RebootNeed  bool      `json:"reboot_needed"`
	RebootSince time.Time `json:"reboot_since"`
	// Pending: packages changed since the last automatic restart, so a
	// server that always asks for a restart is not restarted every night.
	Pending bool `json:"pending"`
	// HoldWeb: an OpenLiteSpeed update was undone; only a request from the
	// panel tries again.
	HoldWeb bool  `json:"hold_web"`
	Runs    []Run `json:"runs"` // newest first
}

// Last is the newest run (zero when there was none).
func (s State) Last() Run {
	if len(s.Runs) == 0 {
		return Run{}
	}
	return s.Runs[0]
}

const maxFile = 1 << 20

// read refuses links and anything that is not a small regular file: the
// directory belongs to the panel.
func read(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, errors.New("fișier refuzat")
	}
	return io.ReadAll(io.LimitReader(f, maxFile))
}

func writeAtomic(path string, b []byte, mode os.FileMode, gid int) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".os-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil && gid >= 0 {
		err = tmp.Chown(-1, gid)
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load reads the settings; anything invalid gives the defaults.
func (p Paths) Load() Settings {
	s := Defaults()
	b, err := read(p.Settings)
	if err != nil || json.Unmarshal(b, &s) != nil || !s.valid() {
		return Defaults()
	}
	return s
}

// Save stores the settings (panel side).
func (p Paths) Save(s Settings) error {
	if !s.valid() {
		return errors.New("ora trebuie să fie între 0 și 23")
	}
	b, _ := json.Marshal(s)
	return writeAtomic(p.Settings, b, 0o640, -1)
}

// Ask requests an update or a restart (panel side).
func (p Paths) Ask(what string, now time.Time) error {
	if what != Install && what != Reboot {
		return fmt.Errorf("cerere necunoscută: %q", what)
	}
	return os.WriteFile(p.Request, []byte(what+" "+now.UTC().Format(time.RFC3339Nano)+"\n"), 0o640)
}

// request returns the raw request and its verb ("" for none).
func (p Paths) request() (raw, verb string) {
	b, err := read(p.Request)
	if err != nil || len(b) > 100 {
		return "", ""
	}
	raw = strings.TrimSpace(string(b))
	verb, _, _ = strings.Cut(raw, " ")
	if verb != Install && verb != Reboot {
		return "", ""
	}
	return raw, verb
}

// ReadState reads root's report; ok is false when there is none yet.
func (p Paths) ReadState() (st State, ok bool) {
	b, err := read(p.State)
	if err != nil {
		return st, false
	}
	return st, json.Unmarshal(b, &st) == nil
}

// Notice is the message worth sending about the last run: a failure, new
// packages, or a restart that is needed. key changes when there is
// something new to say; subject is empty when there is nothing.
func (st State) Notice() (key, subject, body string) {
	r := st.Last()
	if r.At.IsZero() || st.Running {
		return "", "", ""
	}
	key = fmt.Sprintf("%d|%t|%t", r.At.Unix(), r.OK, st.RebootNeed)
	names := make([]string, 0, len(r.Changes))
	for i, c := range r.Changes {
		if i == 20 {
			names = append(names, fmt.Sprintf("… și încă %d", len(r.Changes)-i))
			break
		}
		names = append(names, c.Name+" "+c.New)
	}
	body = strings.Join(names, "\n")
	reboot := ""
	if st.RebootNeed {
		reboot = "\n\nServerul trebuie repornit ca actualizările să aibă efect: panel → Setări → Sistem."
	}
	switch {
	case !r.OK:
		return key, "⚠️ Actualizarea sistemului are o problemă", strings.TrimSpace(r.Message + "\n\n" + body + reboot)
	case len(r.Changes) > 0:
		return key, fmt.Sprintf("🔄 Sistem actualizat: %d pachete", len(r.Changes)), strings.TrimSpace(body + reboot)
	}
	return key, "", ""
}
