package pyapp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RustRoot is where the installer puts the Rust toolchain:
// <RustRoot>/current -> toolchains/1.X.Y-<target>, with bin/cargo and
// bin/rustc.
const RustRoot = "/opt/hpanel/rust"

const maxBuild = time.Hour

// RustVersion is the installed toolchain's version, "" when there is none.
func RustVersion() string { return rustVersion(RustRoot) }

func rustVersion(root string) string {
	l, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil || !isExec(filepath.Join(root, "current", "bin", "cargo")) {
		return ""
	}
	v, _, _ := strings.Cut(filepath.Base(l), "-")
	return v
}

// A Rust site's files besides app/: ~/build is cargo's target directory
// (kept, so the next build is quick), ~/build/hpanel/<name> the program that
// runs. It is a copy: a build in progress never touches the running program.
type rustMarker struct {
	Setup int    `json:"setup"`
	Bin   string `json:"bin"`             // program in ~/build/hpanel, "" = never built
	Error string `json:"error,omitempty"` // the build for Setup failed; Bin is older
}

func (c *child) buildDir() string   { return filepath.Join(c.home, "build") }
func (c *child) runDir() string     { return filepath.Join(c.buildDir(), "hpanel") }
func (c *child) rustMarker() string { return filepath.Join(c.buildDir(), ".hpanel.json") }

func (c *child) rustEnv() []string {
	return []string{"PATH=" + filepath.Join(RustRoot, "current", "bin") + ":" + sysPath,
		"CARGO_TARGET_DIR=" + c.buildDir(), "CARGO_TERM_COLOR=never", "CARGO_TERM_PROGRESS_WHEN=never",
		"CARGO_BUILD_JOBS=" + strconv.Itoa(buildJobs()),
		"ROCKET_ADDRESS=127.0.0.1", "ROCKET_PORT=" + strconv.Itoa(c.app.Port)}
}

// buildJobs is one compiler per processor, but not more than one per GiB.
func buildJobs() int {
	var si syscall.Sysinfo_t
	n := runtime.NumCPU()
	if syscall.Sysinfo(&si) == nil {
		n = min(n, int(uint64(si.Totalram)*uint64(si.Unit)>>30)+1)
	}
	return max(n, 1)
}

// rustMain builds the program (build) or becomes it.
func (c *child) rustMain(build bool, ctl *os.File, fail func(error) error) error {
	if c.app.Mode == ModeCommand {
		return c.start(ctl, "Rust", c.argv(ModeCommand, ""), false)
	}
	var m rustMarker
	if b, err := os.ReadFile(c.rustMarker()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	// The file is the site user's own; the name still must be a name.
	if !binRe.MatchString(m.Bin) || !isExec(filepath.Join(c.runDir(), m.Bin)) {
		m = rustMarker{}
	}
	if !build {
		if m.Bin == "" {
			return fail(errors.New("programul nu e compilat"))
		}
		return c.start(ctl, "Rust", []string{filepath.Join(c.runDir(), m.Bin)}, false)
	}
	if m.Bin == "" || m.Setup != c.app.Setup {
		fmt.Fprintln(ctl, msgInstall)
		bin, err := c.build()
		if err != nil && m.Bin == "" {
			return fail(err)
		}
		m.Setup, m.Error = c.app.Setup, ""
		if err != nil {
			fmt.Println("hpanel: " + err.Error())
			m.Error = oneLine(err.Error())
		} else {
			m.Bin = bin
		}
		b, _ := json.Marshal(m)
		if err := os.WriteFile(c.rustMarker(), b, 0o664); err != nil {
			return fail(err)
		}
	}
	if m.Error != "" {
		fmt.Fprintf(ctl, "%sversiunea nouă nu s-a compilat, rulează cea veche: %s\n", msgWarn, m.Error)
	}
	return nil
}

// build compiles app/ and puts the program in ~/build/hpanel.
func (c *child) build() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), maxBuild)
	defer cancel()
	cargo := filepath.Join(RustRoot, "current", "bin", "cargo")
	if !isExec(cargo) {
		return "", errors.New("Rust nu e instalat pe server")
	}
	if !exists(filepath.Join(c.dir, "Cargo.toml")) {
		return "", errors.New("lipsește app/Cargo.toml: încarcă proiectul în app/ sau alege o comandă de pornire")
	}
	fmt.Printf("hpanel: [%s] compilez aplicația (Rust %s)\n", time.Now().Format(time.RFC3339), RustVersion())
	args := []string{"build", "--release", "--message-format=json-render-diagnostics"}
	if c.app.Target != "" {
		args = append(args, "--bin", c.app.Target)
	}
	fmt.Printf("$ cargo %s\n", strings.Join(args, " "))
	// The sites come before the compiler, for the processor and for memory.
	cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c",
		`echo 500 2>/dev/null >/proc/self/oom_score_adj; exec nice -n 10 "$@"`, "sh", cargo}, args...)...)
	cmd.Dir, cmd.Env, cmd.Stderr = c.dir, c.env(), os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	bins := cargoBins(out)
	if err := cmd.Wait(); err != nil {
		return "", fmt.Errorf("cargo build: %w (vezi jurnalul aplicației)", err)
	}
	name, err := pickBin(bins, c.app.Target, defaultRun(readHead(filepath.Join(c.dir, "Cargo.toml"))))
	if err != nil {
		return "", err
	}
	if c.app.PostInstall != "" {
		if err := c.run(ctx, "/bin/sh", "-c", c.app.PostInstall); err != nil {
			return "", fmt.Errorf("comanda de după compilare: %w (vezi jurnalul aplicației)", err)
		}
	}
	return name, c.keep(name, bins[name])
}

// keep copies the program next to the running one and swaps them.
func (c *child) keep(name, from string) error {
	if err := os.MkdirAll(c.runDir(), 0o755); err != nil {
		return err
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(c.runDir(), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, in)
	err = errors.Join(err, tmp.Chmod(0o755), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(c.runDir(), name))
}

// cargoBins reads cargo's JSON messages: the programs it built, by name.
func cargoBins(r io.Reader) map[string]string {
	bins := map[string]string{}
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		var m struct {
			Reason     string `json:"reason"`
			Executable string `json:"executable"`
			Target     struct {
				Name string   `json:"name"`
				Kind []string `json:"kind"`
			} `json:"target"`
		}
		if json.Unmarshal(line, &m) == nil && m.Reason == "compiler-artifact" && m.Executable != "" && slices.Contains(m.Target.Kind, "bin") {
			bins[m.Target.Name] = m.Executable
		}
		if err != nil {
			return bins
		}
	}
}

func pickBin(bins map[string]string, target, def string) (string, error) {
	var names []string
	for n := range bins {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range []string{target, def} {
		if n != "" && bins[n] != "" && binRe.MatchString(n) {
			return n, nil
		}
	}
	switch {
	case len(names) == 0:
		return "", errors.New("proiectul nu are niciun program (doar biblioteci)")
	case len(names) > 1:
		return "", fmt.Errorf("proiectul are mai multe programe (%s): scrie în „Program” care pornește site-ul", strings.Join(names, ", "))
	case !binRe.MatchString(names[0]):
		return "", fmt.Errorf("nume de program neacceptat: %q", names[0])
	}
	return names[0], nil
}

var defaultRunRe = regexp.MustCompile(`(?m)^\s*default-run\s*=\s*"([^"]+)"`)

func defaultRun(cargoToml string) string {
	if m := defaultRunRe.FindStringSubmatch(cargoToml); m != nil {
		return m[1]
	}
	return ""
}
