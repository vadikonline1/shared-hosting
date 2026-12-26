// Package pyapp runs the Python sites (Django, Flask, FastAPI, any WSGI or
// ASGI application, or a command that listens on $PORT) the way PHP sites
// run: natively, as the site's own Linux user, with a Python version chosen
// per site. Rust sites (Axum, Actix, Rocket, any program that listens on
// $PORT) run the same way; see rust.go for how they are built.
//
// The panel (no root) writes the list of applications into a file. A small
// root daemon (hpanel-python.service, only CAP_SETUID, CAP_SETGID, CAP_KILL
// and CAP_DAC_READ_SEARCH) checks every entry again and keeps one process
// per site running, started through `hpanel py-exec` with the identity of
// hp_<slug>. Everything that touches the site's files (virtual environment,
// pip, cargo, the application) happens in that process, never as root.
//
// The daemon owns the site's loopback port and hands it over as an open
// socket, so no other local user can take the port while the application
// restarts.
package pyapp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/siteusers"
)

// Modes.
const (
	ModeAuto    = "auto"    // look at the code (Detect)
	ModeWSGI    = "wsgi"    // gunicorn
	ModeASGI    = "asgi"    // uvicorn
	ModeCommand = "command" // own command, listening on 127.0.0.1:$PORT
	ModeCargo   = "cargo"   // Rust: build app/ and run the program
)

// LangRust is App.Lang of a Rust site; empty = Python.
const LangRust = "rust"

const (
	MaxWorkers     = 8
	DefaultWorkers = 2
	MinPort        = 1024
)

// App is one Python or Rust site as the panel describes it. Any difference from the
// running one restarts the application.
type App struct {
	Domain string `json:"domain"`
	Slug   string `json:"slug"`
	Port   int    `json:"port"`
	Lang   string `json:"lang,omitempty"`
	Python string `json:"python,omitempty"` // "3.14"
	Mode   string `json:"mode"`
	// Target is module:object for WSGI/ASGI, the program's name for Rust;
	// empty = found in the code.
	Target  string `json:"target,omitempty"`
	Command string `json:"command,omitempty"`
	Workers int    `json:"workers"`
	// PostInstall runs after the packages are installed (migrations, static
	// files), in app/, with the environment's bin directory in PATH.
	PostInstall string   `json:"post_install,omitempty"`
	Env         []string `json:"env,omitempty"`
	Stopped     bool     `json:"stopped,omitempty"`
	// Restart and Setup are counters: a new Setup also reinstalls the
	// requirements (builds the program again).
	Restart int `json:"restart"`
	Setup   int `json:"setup"`
}

type file struct {
	Apps []App `json:"apps"`
}

var (
	versionRe = regexp.MustCompile(`^3\.[0-9]{1,2}$`)
	targetRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_.]*(\(\))?$`)
	binRe     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)
	envRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}=`)
	dirRe     = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*){0,5}$`)
)

// ValidPublicDir accepts a directory inside app/ to serve directly:
// relative, no hidden or parent parts.
func ValidPublicDir(d string) bool { return len(d) <= 200 && dirRe.MatchString(d) }

// ownPort reports whether the application opens 127.0.0.1:$PORT itself
// instead of getting the open socket from the daemon.
func (a App) ownPort() bool { return a.Mode == ModeCommand || a.Lang == LangRust }

// builds reports whether the program is compiled before it runs.
func (a App) builds() bool { return a.Lang == LangRust && a.Mode == ModeCargo }

// Validate checks an application (both sides).
func (a App) Validate() error {
	if err := (siteusers.Request{Op: "create", Domain: a.Domain, Slug: a.Slug}).Validate(); err != nil {
		return err
	}
	if a.Port < MinPort || a.Port > 65535 {
		return errors.New("port invalid")
	}
	switch a.Lang {
	case "":
		if !versionRe.MatchString(a.Python) {
			return fmt.Errorf("versiune Python invalidă: %q", a.Python)
		}
	case LangRust:
	default:
		return errors.New("limbaj necunoscut")
	}
	switch a.Mode {
	case ModeAuto, ModeWSGI, ModeASGI, ModeCargo:
		if (a.Mode == ModeCargo) != (a.Lang == LangRust) {
			return errors.New("mod de pornire necunoscut")
		}
	case ModeCommand:
		if strings.TrimSpace(a.Command) == "" {
			return errors.New("completează comanda de pornire (aplicația trebuie să asculte pe 127.0.0.1:$PORT)")
		}
	default:
		return errors.New("mod de pornire necunoscut")
	}
	if a.Lang == LangRust {
		if a.Target != "" && !binRe.MatchString(a.Target) {
			return errors.New("nume de program invalid: folosește numele din Cargo.toml, de ex. server")
		}
	} else if a.Target != "" && !targetRe.MatchString(a.Target) {
		return errors.New("modul invalid: folosește modul:obiect, de ex. main:app sau proiect.wsgi:application")
	}
	if a.Workers < 1 || a.Workers > MaxWorkers {
		return fmt.Errorf("procese: între 1 și %d", MaxWorkers)
	}
	for _, c := range []string{a.Command, a.PostInstall} {
		if len(c) > 2000 || strings.ContainsAny(c, "\x00\r\n") {
			return errors.New("comandă invalidă: o singură linie, cel mult 2000 de caractere")
		}
	}
	for _, e := range a.Env {
		if !envRe.MatchString(e) || strings.ContainsRune(e, 0) {
			return errors.New("variabilă de mediu invalidă")
		}
	}
	return nil
}

// Write saves the applications for the daemon (panel side). Only the panel
// and root can read the file: it holds the sites' environment variables.
func Write(path string, apps []App) error {
	b, err := json.MarshalIndent(file{Apps: apps}, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, b, 0o600)
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pyapps-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func load(path string) ([]App, error) {
	// The panel owns this path; root must not follow a link from it.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 16<<20 {
		return nil, errors.New("fișier de aplicații invalid")
	}
	var v file
	return v.Apps, json.NewDecoder(f).Decode(&v)
}

// States shown in the panel.
const (
	StateInstalling = "installing"
	StateStarting   = "starting"
	StateRunning    = "running"
	StateStopped    = "stopped"
	StateFailed     = "failed"
)

// Status is what the daemon reports about one application.
type Status struct {
	Domain  string    `json:"domain"`
	State   string    `json:"state"`
	Message string    `json:"message,omitempty"`
	Since   time.Time `json:"since"`
	// Building: a new version is being compiled while the old one runs.
	Building bool `json:"building,omitempty"`
}

// ReadStatus returns the daemon's report by domain.
func ReadStatus(path string) (map[string]Status, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l []Status
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	out := map[string]Status{}
	for _, s := range l {
		out[s.Domain] = s
	}
	return out, nil
}

// LogPath is the application's log (output of pip and of the application).
func LogPath(dir, domain string) string { return filepath.Join(dir, domain+".log") }

// PythonRoot is where the installer puts the Python versions that do not
// come from the distribution: <PythonRoot>/3.14/bin/python3.
const PythonRoot = "/opt/hpanel/python"

// Versions lists the installed Python versions a site can use, newest first.
func Versions() []string { return versions(PythonRoot, "/usr") }

func versions(root, usr string) []string {
	var out []string
	add := func(v string) {
		if versionRe.MatchString(v) && !slices.Contains(out, v) && binary(root, usr, v) != "" {
			out = append(out, v)
		}
	}
	own, _ := filepath.Glob(filepath.Join(root, "3.*"))
	for _, p := range own {
		add(filepath.Base(p))
	}
	sys, _ := filepath.Glob(filepath.Join(usr, "bin", "python3.*"))
	for _, p := range sys {
		add(strings.TrimPrefix(filepath.Base(p), "python"))
	}
	slices.SortFunc(out, func(a, b string) int { return minor(b) - minor(a) })
	return out
}

func minor(v string) int {
	n := 0
	fmt.Sscanf(v, "3.%d", &n)
	return n
}

// Binary is the interpreter of a version, or "" when it is not installed.
func Binary(v string) string { return binary(PythonRoot, "/usr", v) }

func binary(root, usr, v string) string {
	if !versionRe.MatchString(v) || minor(v) < 9 {
		return ""
	}
	if p := filepath.Join(root, v, "bin", "python3"); isExec(p) {
		return p
	}
	p := filepath.Join(usr, "bin", "python"+v)
	if !isExec(p) {
		return ""
	}
	// Debian ships venv/ensurepip in a separate package.
	for _, lib := range []string{"lib", "lib64"} {
		if fi, err := os.Stat(filepath.Join(usr, lib, "python"+v, "ensurepip")); err == nil && fi.IsDir() {
			return p
		}
	}
	return ""
}

func isExec(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}
