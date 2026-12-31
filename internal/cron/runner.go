package cron

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/phpext"
	"github.com/vadikonline1/shared-hosting/internal/sitelogs"
)

// Job is one entry of the jobs file the panel writes.
type Job struct {
	ID       int64  `json:"id"`
	Site     string `json:"site"`
	Dir      string `json:"dir"` // site root; also the working directory
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	// PHPDir is the site's lsphp bin dir when it differs from the server's
	// default PHP; it replaces File.PathExtra for this job.
	PHPDir string `json:"php_dir,omitempty"`
	// PHPIni is PHP_INI_SCAN_DIR: the site's extensions and php.ini values.
	PHPIni string `json:"php_ini,omitempty"`
	// User is the site's own Linux user (per-site users). A daemon running
	// as root runs the job as this user, after checking that it is a site
	// user whose home is the job's directory.
	User string `json:"user,omitempty"`
}

type File struct {
	PathExtra string `json:"path_extra"` // e.g. the lsphp bin dir, so "php" works
	SitesRoot string `json:"sites_root"`
	Jobs      []Job  `json:"jobs"`
}

// MaxRuntime bounds one run of a job.
const MaxRuntime = time.Hour

// Write saves the jobs file atomically (panel side).
func Write(path string, f File) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".jobs-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func load(path string) (File, error) {
	var f File
	b, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(b, &f)
}

// Options configure the daemon.
type Options struct {
	// Root is where site directories live. When set it is used instead of
	// the jobs file's SitesRoot (the root daemon trusts no path the panel
	// wrote).
	Root string
	// Exec runs a job as its site user (root daemon); nil runs it here.
	Exec func(ctx context.Context, j Job, pathExtra string, at time.Time) error
}

// Daemon runs due jobs at the start of every minute until ctx ends.
func Daemon(ctx context.Context, jobsPath string) { DaemonWith(ctx, jobsPath, Options{}) }

// DaemonWith is Daemon with options.
func DaemonWith(ctx context.Context, jobsPath string, o Options) {
	var running sync.Map // job id -> struct{}: no overlapping runs
	for {
		now := time.Now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		f, err := load(jobsPath)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Printf("cron: %v", err)
			}
			continue
		}
		for _, j := range f.Jobs {
			s, err := Parse(j.Schedule)
			if err != nil || !s.Due(next) {
				continue
			}
			root := f.SitesRoot
			if o.Root != "" {
				root = o.Root
			}
			if !insideRoot(root, j.Dir) {
				log.Printf("cron: job %d: director în afara site-urilor, ignorat", j.ID)
				continue
			}
			if _, busy := running.LoadOrStore(j.ID, struct{}{}); busy {
				appendLog(j, fmt.Sprintf("[%s] job %d sărit: rulează încă\n", next.Format(time.RFC3339), j.ID))
				continue
			}
			go func(j Job) {
				defer running.Delete(j.ID)
				extra := f.PathExtra
				if phpDirOK(j.PHPDir) {
					extra = j.PHPDir
				}
				if o.Exec != nil {
					if err := o.Exec(ctx, j, extra, next); err != nil {
						log.Printf("cron: job %d (%s): %v", j.ID, j.Site, err)
					}
					return
				}
				Run(ctx, j, extra, next)
			}(j)
		}
	}
}

// phpDirOK accepts only an lsphp bin directory as a job's PATH prefix.
func phpDirOK(d string) bool {
	if d == "" || filepath.Clean(d) != d {
		return false
	}
	rest, ok := strings.CutPrefix(d, "/usr/local/lsws/lsphp")
	num, ok2 := strings.CutSuffix(rest, "/bin")
	return ok && ok2 && num != "" && strings.Trim(num, "0123456789") == ""
}

func insideRoot(root, dir string) bool {
	root, dir = filepath.Clean(root), filepath.Clean(dir)
	return root != "" && filepath.Dir(dir) == root
}

// Run executes one job and appends its output to <site>/logs/cron.log.
func Run(ctx context.Context, j Job, pathExtra string, at time.Time) {
	ctx, cancel := context.WithTimeout(ctx, MaxRuntime)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", j.Command)
	cmd.Dir = j.Dir
	path := "/usr/local/bin:/usr/bin:/bin"
	if pathExtra != "" {
		path = pathExtra + ":" + path
	}
	cmd.Env = []string{"PATH=" + path, "HOME=" + j.Dir, "SITE=" + j.Site, "LANG=C.UTF-8", "TMPDIR=" + filepath.Join(j.Dir, "tmp")}
	if phpext.ScanDirOK(j.PHPIni) {
		cmd.Env = append(cmd.Env, "PHP_INI_SCAN_DIR="+j.PHPIni)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	start := time.Now()
	out, err := cmd.CombinedOutput()
	status := "ok"
	if err != nil {
		status = err.Error()
	}
	if len(out) > 64<<10 {
		out = append(out[:64<<10], []byte("\n… (trunchiat)\n")...)
	}
	appendLog(j, fmt.Sprintf("[%s] job %d `%s` → %s (%s)\n%s", at.Format(time.RFC3339), j.ID, oneLine(j.Command), status,
		time.Since(start).Round(time.Millisecond), out))
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

func appendLog(j Job, text string) {
	// The panel rotates it too; a job that prints a lot does not wait.
	if err := sitelogs.RotateIfBig(j.Dir, "cron.log", 5<<20, time.Now()); err != nil {
		log.Printf("cron: rotirea logului %s: %v", j.Site, err)
	}
	f, err := os.OpenFile(filepath.Join(j.Dir, "logs", "cron.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o664)
	if err != nil {
		log.Printf("cron: log %s: %v", j.Site, err)
		return
	}
	defer f.Close()
	_, _ = f.WriteString(text)
}
