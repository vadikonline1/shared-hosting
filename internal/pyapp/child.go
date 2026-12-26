package pyapp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// File descriptors `hpanel py-exec` gets from the daemon.
const (
	fdListen  = 3 // the site's listening socket (/dev/null for ModeCommand)
	fdControl = 4 // progress to the daemon, one line each
)

// Messages on the control socket. The daemon answers msgStart with one line
// once it no longer answers on the port itself.
const (
	msgInstall = "install"
	msgStart   = "start"
	msgError   = "error "
	msgWarn    = "warn " // it can run, but not as asked (an older build)
)

const maxInstall = 20 * time.Minute

// request is what the daemon hands to py-exec.
type request struct {
	App  App    `json:"app"`
	Home string `json:"home"`
	// Build: only compile the program (Rust), do not start it.
	Build bool `json:"build,omitempty"`
}

// marker records what the environment was last installed for.
type marker struct {
	Python string `json:"python"`
	Setup  int    `json:"setup"`
}

// ExecMain is `hpanel py-exec`: as the site user, prepare the virtual
// environment if needed and become the application's server.
func ExecMain() error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("py-exec nu rulează ca root")
	}
	// Not for pip and the other helpers, only for the application.
	syscall.CloseOnExec(fdListen)
	syscall.CloseOnExec(fdControl)
	var r request
	if err := json.NewDecoder(os.Stdin).Decode(&r); err != nil {
		return err
	}
	ctl := os.NewFile(fdControl, "control")
	fail := func(err error) error {
		fmt.Println("hpanel: " + err.Error())
		fmt.Fprintf(ctl, "%s%s\n", msgError, oneLine(err.Error()))
		return err
	}
	if err := r.App.Validate(); err != nil {
		return fail(err)
	}
	syscall.Umask(0o002)
	_ = unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: 512, Max: 512})
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
	c := &child{app: r.App, home: r.Home, dir: filepath.Join(r.Home, "app"), venv: filepath.Join(r.Home, "venv")}
	if err := os.Chdir(c.dir); err != nil {
		return fail(fmt.Errorf("lipsește directorul app/: %w", err))
	}
	if c.app.Lang == LangRust {
		return c.rustMain(r.Build, ctl, fail)
	}
	mode, target := c.app.Mode, c.app.Target
	if mode != ModeCommand && target == "" {
		if mode, target = Detect(c.dir, c.app.Mode); target == "" {
			return fail(errors.New("nu am găsit aplicația în app/: completează modulul (de ex. main:app) sau o comandă de pornire"))
		}
	} else if mode == ModeAuto {
		mode = kindOf(c.dir, target)
	}
	if !c.installed() {
		fmt.Fprintln(ctl, msgInstall)
		if err := c.install(mode); err != nil {
			return fail(err)
		}
	}
	argv := c.argv(mode, target)
	return c.start(ctl, "Python "+c.app.Python, argv, mode != ModeCommand)
}

// start becomes the application once the daemon has let go of the port.
func (c *child) start(ctl *os.File, what string, argv []string, passSocket bool) error {
	fmt.Printf("hpanel: [%s] pornesc (%s): %s\n", time.Now().Format(time.RFC3339), what, strings.Join(argv, " "))
	fmt.Fprintln(ctl, msgStart)
	if _, err := bufio.NewReader(ctl).ReadString('\n'); err != nil {
		return fmt.Errorf("daemonul nu răspunde: %w", err)
	}
	if passSocket {
		if _, err := unix.FcntlInt(fdListen, unix.F_SETFD, 0); err != nil {
			return err
		}
	}
	if null, err := os.Open(os.DevNull); err == nil {
		_ = unix.Dup2(int(null.Fd()), 0)
	}
	return syscall.Exec(argv[0], argv, c.env())
}

// kindOf tells how to serve a target given without a mode: by the module's
// source, else WSGI.
func kindOf(dir, target string) string {
	mod, _, _ := strings.Cut(target, ":")
	base := filepath.Join(dir, strings.ReplaceAll(mod, ".", "/"))
	for _, p := range []string{base + ".py", filepath.Join(base, "__init__.py")} {
		if src := readHead(p); src != "" {
			if strings.HasSuffix(mod, "asgi") {
				return ModeASGI
			}
			if k, _ := detectIn(src, false); k != "" {
				return k
			}
			if asgiHint.MatchString(src) {
				return ModeASGI
			}
		}
	}
	return ModeWSGI
}

type child struct {
	app             App
	home, dir, venv string
}

func (c *child) python() string     { return filepath.Join(c.venv, "bin", "python") }
func (c *child) markerPath() string { return filepath.Join(c.venv, ".hpanel.json") }

const sysPath = "/usr/local/bin:/usr/bin:/bin"

func (c *child) env() []string {
	port := strconv.Itoa(c.app.Port)
	// The user's variables come last but cannot be duplicated: the ones
	// below win only when the user did not set them.
	set := map[string]bool{}
	var out []string
	for _, e := range c.app.Env {
		k, _, _ := strings.Cut(e, "=")
		set[k] = true
		out = append(out, e)
	}
	defaults := []string{"HOME=" + c.home, "TMPDIR=" + filepath.Join(c.home, "tmp"), "LANG=C.UTF-8", "SITE=" + c.app.Domain, "HOST=127.0.0.1"}
	if c.app.Lang == LangRust {
		defaults = append(defaults, c.rustEnv()...)
	} else {
		defaults = append(defaults, "PATH="+filepath.Join(c.venv, "bin")+":"+sysPath, "VIRTUAL_ENV="+c.venv, "PYTHONUNBUFFERED=1")
	}
	for _, e := range defaults {
		if k, _, _ := strings.Cut(e, "="); !set[k] {
			out = append(out, e)
		}
	}
	if set["PORT"] {
		// The port belongs to the panel.
		kept := out[:0]
		for _, e := range out {
			if !strings.HasPrefix(e, "PORT=") {
				kept = append(kept, e)
			}
		}
		out = kept
	}
	return append(out, "PORT="+port)
}

// installed reports whether the environment matches the settings.
func (c *child) installed() bool {
	var m marker
	b, err := os.ReadFile(c.markerPath())
	return err == nil && json.Unmarshal(b, &m) == nil && m == (marker{c.app.Python, c.app.Setup}) && isExec(c.python())
}

func (c *child) install(mode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), maxInstall)
	defer cancel()
	fmt.Printf("hpanel: [%s] instalez aplicația (Python %s)\n", time.Now().Format(time.RFC3339), c.app.Python)
	bin := Binary(c.app.Python)
	if bin == "" {
		return fmt.Errorf("Python %s nu e instalat pe server", c.app.Python)
	}
	if !isExec(c.python()) || c.venvVersion() != c.app.Python {
		if err := os.RemoveAll(c.venv); err != nil {
			return err
		}
		if err := c.run(ctx, bin, "-m", "venv", c.venv); err != nil {
			return fmt.Errorf("mediul virtual: %w", err)
		}
	} else {
		_ = os.Remove(c.markerPath()) // until everything below worked
	}
	pip := []string{"-m", "pip", "install", "--no-input", "--no-cache-dir", "--disable-pip-version-check", "--progress-bar", "off"}
	switch {
	case exists(filepath.Join(c.dir, "requirements.txt")):
		if err := c.run(ctx, c.python(), append(pip, "-r", "requirements.txt")...); err != nil {
			return fmt.Errorf("pip install -r requirements.txt: %w (vezi jurnalul aplicației)", err)
		}
	case exists(filepath.Join(c.dir, "pyproject.toml")):
		if err := c.run(ctx, c.python(), append(pip, ".")...); err != nil {
			return fmt.Errorf("pip install (pyproject.toml): %w (vezi jurnalul aplicației)", err)
		}
	}
	mod, pkg := "", ""
	switch mode {
	case ModeWSGI:
		mod, pkg = "gunicorn", "gunicorn"
	case ModeASGI:
		mod, pkg = "uvicorn", "uvicorn[standard]"
	}
	// The application's own pinned version is kept.
	if mod != "" && exec.CommandContext(ctx, c.python(), "-I", "-c", "import "+mod).Run() != nil {
		if err := c.run(ctx, c.python(), append(pip, pkg)...); err != nil {
			return fmt.Errorf("pip install %s: %w (vezi jurnalul aplicației)", pkg, err)
		}
	}
	if c.app.PostInstall != "" {
		if err := c.run(ctx, "/bin/sh", "-c", c.app.PostInstall); err != nil {
			return fmt.Errorf("comanda de după instalare: %w (vezi jurnalul aplicației)", err)
		}
	}
	b, _ := json.Marshal(marker{c.app.Python, c.app.Setup})
	return os.WriteFile(c.markerPath(), b, 0o664)
}

// venvVersion is the 3.X of the existing environment, from pyvenv.cfg.
func (c *child) venvVersion() string {
	b, _ := os.ReadFile(filepath.Join(c.venv, "pyvenv.cfg"))
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, "=")
		if k = strings.TrimSpace(k); k == "version" || k == "version_info" {
			if p := strings.SplitN(strings.TrimSpace(v), ".", 3); len(p) >= 2 {
				return p[0] + "." + p[1]
			}
		}
	}
	return ""
}

func (c *child) run(ctx context.Context, name string, args ...string) error {
	fmt.Printf("$ %s %s\n", name, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = c.dir, c.env(), os.Stdout, os.Stderr
	return cmd.Run()
}

func (c *child) argv(mode, target string) []string {
	w := strconv.Itoa(c.app.Workers)
	switch mode {
	case ModeCommand:
		return []string{"/bin/sh", "-c", c.app.Command}
	case ModeASGI:
		a := []string{c.python(), "-m", "uvicorn", "--fd", strconv.Itoa(fdListen), "--workers", w,
			"--proxy-headers", "--forwarded-allow-ips", "127.0.0.1", "--no-access-log"}
		if t, ok := strings.CutSuffix(target, "()"); ok {
			a, target = append(a, "--factory"), t
		}
		return append(a, target)
	}
	return []string{c.python(), "-m", "gunicorn", "--bind", "fd://" + strconv.Itoa(fdListen), "--workers", w,
		"--threads", "4", "--timeout", "120", target}
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}
