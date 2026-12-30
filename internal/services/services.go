// Package services lets the panel start, stop and restart a fixed list of
// system services without root: the panel drops a small request file in a
// spool directory and a root systemd unit (hpanel-services.path, then
// "hpanel service-apply") checks it against the same fixed list and runs
// systemctl. Reading the state needs no privileges.
package services

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/outmail"
)

// Service is one unit the panel may control.
type Service struct {
	Unit, Name, Desc string
	// NoStop: only restart (the panel itself is served through it).
	NoStop bool
	// Need: "apps", "mail", "postgres" or "dns" when the service is only needed by sites of
	// that kind; such services are stopped automatically when unused.
	Need string
}

// Known is the fixed allowlist, checked again by the root side.
var Known = []Service{
	{Unit: "lsws", Name: "Server web + PHP", Desc: "OpenLiteSpeed și procesele PHP (lsphp) ale site-urilor", NoStop: true},
	{Unit: "mariadb", Name: "MariaDB", Desc: "bazele de date ale site-urilor și ale webmailului"},
	{Unit: "exim4", Name: "Exim (SMTP)", Desc: "trimiterea și primirea e-mailurilor"},
	{Unit: "exim", Name: "Exim (SMTP)", Desc: "trimiterea și primirea e-mailurilor"},
	{Unit: "dovecot", Name: "Dovecot (IMAP/POP3)", Desc: "căsuțele de e-mail", Need: "mail"},
	{Unit: "rspamd", Name: "Rspamd", Desc: "filtrul antispam", Need: "mail"},
	{Unit: "postgresql", Name: "PostgreSQL", Desc: "bazele de date PostgreSQL ale site-urilor", Need: "postgres"},
	{Unit: "named", Name: "BIND (DNS)", Desc: "zonele DNS ale domeniilor fără Cloudflare", Need: "dns"},
	{Unit: "redis-server", Name: "Redis", Desc: "cache"},
	{Unit: "redis", Name: "Redis", Desc: "cache"},
	{Unit: "valkey", Name: "Valkey", Desc: "cache"},
	{Unit: "clamav-daemon", Name: "ClamAV", Desc: "antivirus pentru fișierele încărcate"},
	{Unit: "clamd@scan", Name: "ClamAV", Desc: "antivirus pentru fișierele încărcate"},
	{Unit: "clamav-freshclam", Name: "ClamAV freshclam", Desc: "actualizarea semnăturilor antivirus"},
	{Unit: "hpapps-docker", Name: "Docker (rootless)", Desc: "containerele site-urilor Node.js și Docker", Need: "apps"},
	{Unit: "hpanel-cron", Name: "Cron", Desc: "sarcinile programate ale site-urilor"},
	{Unit: "hpanel-python", Name: "Python și Rust", Desc: "aplicațiile site-urilor Python și Rust"},
}

// Lookup finds a unit in the allowlist.
func Lookup(unit string) (Service, bool) {
	for _, s := range Known {
		if s.Unit == unit {
			return s, true
		}
	}
	return Service{}, false
}

// Request asks root to act on a unit.
type Request struct {
	Unit   string `json:"unit"`
	Action string `json:"action"` // start, stop, restart
	Auto   bool   `json:"auto,omitempty"`
	// Msgs are held messages of Exim's queue (Unit EximQueue, Action
	// "deliver" or "remove"): changing the queue needs root too, because the
	// panel runs without the right to gain privileges (exim is setuid).
	Msgs []string `json:"msgs,omitempty"`
}

// EximQueue is not a service: requests with it change the mail queue.
const EximQueue = "exim-queue"

// MaxMsgs of one request, so that it stays under the size readRequest takes.
const MaxMsgs = 100

// Validate checks a request against the allowlist.
func (r Request) Validate() error {
	if r.Unit == EximQueue {
		if r.Action != "deliver" && r.Action != "remove" {
			return fmt.Errorf("acțiune necunoscută: %q", r.Action)
		}
		if len(r.Msgs) == 0 || len(r.Msgs) > MaxMsgs {
			return errors.New("număr de mesaje invalid")
		}
		for _, id := range r.Msgs {
			if !outmail.ValidID(id) {
				return fmt.Errorf("id de mesaj invalid: %q", id)
			}
		}
		return nil
	}
	if len(r.Msgs) > 0 {
		return errors.New("cerere invalidă")
	}
	s, ok := Lookup(r.Unit)
	if !ok {
		return fmt.Errorf("serviciu necunoscut: %q", r.Unit)
	}
	switch r.Action {
	case "start", "restart":
	case "stop":
		if s.NoStop {
			return fmt.Errorf("%s nu poate fi oprit din panel, doar repornit", s.Name)
		}
	default:
		return fmt.Errorf("acțiune necunoscută: %q", r.Action)
	}
	return nil
}

// Args is the systemctl command line for a request. Stopping also
// disables the unit (and starting enables it), so it stays down after a
// reboot and the monitor does not report it as failed.
func (r Request) Args() []string {
	switch r.Action {
	case "start":
		return []string{"enable", "--now", "--", r.Unit}
	case "stop":
		return []string{"disable", "--now", "--", r.Unit}
	}
	return []string{"restart", "--", r.Unit}
}

// Submit writes a request into the spool directory (panel side).
func Submit(spool string, r Request) error {
	if err := r.Validate(); err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	name := filepath.Join(spool, strconv.FormatInt(time.Now().UnixNano(), 10)+".json")
	// Written next to the spool and renamed in, so the root side (which runs
	// while the directory is not empty) never sees a partial file.
	tmp := filepath.Join(filepath.Dir(spool), ".service-"+filepath.Base(name))
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

// Result is what the root side last did, for the panel page.
type Result struct {
	Time   time.Time `json:"time"`
	Unit   string    `json:"unit"`
	Action string    `json:"action"`
	Error  string    `json:"error,omitempty"`
}

// Apply runs every pending request of the spool (root side) and removes
// it. Each file is validated again; anything else is deleted unread.
func Apply(spool, resultPath, systemctl string) error {
	ents, err := os.ReadDir(spool)
	if err != nil {
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	var results []Result
	if b, err := os.ReadFile(resultPath); err == nil {
		_ = json.Unmarshal(b, &results)
	}
	for i, e := range ents {
		p := filepath.Join(spool, e.Name())
		if i >= 50 {
			// Too many at once: drop the rest, so the directory empties
			// and the path unit stops triggering.
			os.Remove(p)
			continue
		}
		r, err := readRequest(p)
		os.Remove(p)
		res := Result{Time: time.Now(), Unit: r.Unit, Action: r.Action}
		if err == nil {
			err = r.Validate()
		}
		if err == nil && r.Auto && r.Action == "stop" {
			// The installer starts and restarts the same services: a stop in
			// between makes it fail. The panel asks again in a few minutes.
			unlock, busy := installing()
			if busy {
				continue
			}
			defer unlock()
		}
		if err == nil && r.Unit == EximQueue {
			if err = eximQueue(r); err == nil {
				continue // the panel sees it in the queue
			}
		} else if err == nil {
			out, cerr := exec.Command(systemctl, r.Args()...).CombinedOutput()
			if cerr != nil {
				err = fmt.Errorf("%v: %s", cerr, strings.TrimSpace(string(out)))
			}
		}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	if len(results) > 20 {
		results = results[len(results)-20:]
	}
	b, _ := json.Marshal(results)
	return os.WriteFile(resultPath, b, 0o644)
}

// installLock is held by install.sh and update.sh while they run.
var installLock = "/run/hpanel-update.lock"

// installing reports whether an install or update runs now. If not, none
// starts until unlock is called.
func installing() (unlock func(), busy bool) {
	f, err := os.Open(installLock)
	if err != nil {
		return func() {}, false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, true
	}
	return func() { f.Close() }, false
}

// eximQueue runs exim on held messages. Tests replace runCmd.
func eximQueue(r Request) error {
	bin := ""
	for _, b := range []string{"/usr/sbin/exim4", "/usr/sbin/exim"} {
		if _, err := os.Stat(b); err == nil {
			bin = b
			break
		}
	}
	if r.Action == "remove" {
		return runCmd(bin, append([]string{"-Mrm"}, r.Msgs...)...)
	}
	if err := runCmd(bin, append([]string{"-Mt"}, r.Msgs...)...); err != nil {
		return err
	}
	// The delivery itself can take minutes: not in this unit, which other
	// requests wait for. If it fails, Exim's queue runner tries again.
	return runCmd("systemd-run", append([]string{"--quiet", "--collect", "--", bin, "-M"}, r.Msgs...)...)
}

var runCmd = func(name string, args ...string) error {
	if name == "" {
		return errors.New("Exim nu e instalat")
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", filepath.Base(name), args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func readRequest(p string) (Request, error) {
	var r Request
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return r, errors.New("cerere invalidă")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return r, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, errors.New("cerere invalidă")
	}
	return r, nil
}

// Results reads the root side's last results, newest first.
func Results(path string) []Result {
	var res []Result
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &res)
	}
	for i, j := 0, len(res)-1; i < j; i, j = i+1, j-1 {
		res[i], res[j] = res[j], res[i]
	}
	return res
}

// State of an installed unit.
type State struct {
	Service
	Active  string // active, inactive, failed, activating...
	Enabled string // enabled, disabled, static...
	Memory  uint64 // bytes, 0 if unknown
	Since   time.Time
}

func (s State) Running() bool {
	return s.Active == "active" || s.Active == "activating" || s.Active == "reloading"
}

// States reads the installed units of the allowlist (no privileges).
func States(ctx context.Context, systemctl string) ([]State, error) {
	units := make([]string, len(Known))
	for i, s := range Known {
		units[i] = s.Unit
	}
	args := append([]string{"show", "--property=Id,LoadState,ActiveState,UnitFileState,MemoryCurrent,ActiveEnterTimestamp", "--"}, units...)
	out, err := exec.CommandContext(ctx, systemctl, args...).Output()
	if err != nil && len(out) == 0 {
		return nil, err
	}
	var res []State
	cur := map[string]string{}
	flush := func() {
		id := strings.TrimSuffix(cur["Id"], ".service")
		if s, ok := Lookup(id); ok && cur["LoadState"] == "loaded" {
			st := State{Service: s, Active: cur["ActiveState"], Enabled: cur["UnitFileState"]}
			if m, err := strconv.ParseUint(cur["MemoryCurrent"], 10, 64); err == nil && m < 1<<50 {
				st.Memory = m
			}
			if t := cur["ActiveEnterTimestamp"]; t != "" {
				st.Since, _ = time.Parse("Mon 2006-01-02 15:04:05 MST", t)
			}
			res = append(res, st)
		}
		cur = map[string]string{}
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if sc.Text() == "" {
			flush()
			continue
		}
		k, v, _ := strings.Cut(sc.Text(), "=")
		cur[k] = v
	}
	flush()
	return res, nil
}
