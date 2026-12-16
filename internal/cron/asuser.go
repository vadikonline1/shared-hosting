package cron

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/siteusers"
)

// ExecRequest is what the root daemon hands to `hpanel cron-exec`, which
// runs with the site user's identity.
type ExecRequest struct {
	Job       Job       `json:"job"`
	PathExtra string    `json:"path_extra"`
	At        time.Time `json:"at"`
}

// SiteUser resolves the user a job runs as: a site user (hp_…) whose home
// is exactly the job's directory. Anything else is refused.
func SiteUser(j Job) (uid, gid uint32, err error) {
	if !siteusers.ValidUser(j.User) {
		return 0, 0, fmt.Errorf("utilizator de site invalid %q", j.User)
	}
	u, err := user.Lookup(j.User)
	if err != nil {
		return 0, 0, err
	}
	if filepath.Clean(u.HomeDir) != filepath.Clean(j.Dir) {
		return 0, 0, errors.New("directorul jobului nu e al utilizatorului")
	}
	ui, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gi, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || ui == 0 || gi == 0 {
		return 0, 0, errors.New("uid/gid invalid")
	}
	return uint32(ui), uint32(gi), nil
}

// ExecAs returns an Options.Exec that re-runs this binary (`self cron-exec`)
// as the job's site user. Every file the job touches, including its log, is
// opened by that user, never by root.
func ExecAs(self string) func(ctx context.Context, j Job, pathExtra string, at time.Time) error {
	return func(ctx context.Context, j Job, pathExtra string, at time.Time) error {
		uid, gid, err := SiteUser(j)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(ExecRequest{Job: j, PathExtra: pathExtra, At: at})
		ctx, cancel := context.WithTimeout(ctx, MaxRuntime+time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, "cron-exec")
		cmd.Stdin = bytes.NewReader(b)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Setpgid:    true,
			Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}},
		}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v %s", err, bytes.TrimSpace(out))
		}
		return nil
	}
}

// ExecMain is `hpanel cron-exec`: read the request and run it here. It
// refuses to run as root.
func ExecMain() error {
	if os.Geteuid() == 0 {
		return errors.New("cron-exec nu rulează ca root")
	}
	var r ExecRequest
	if err := json.NewDecoder(os.Stdin).Decode(&r); err != nil {
		return err
	}
	Run(context.Background(), r.Job, r.PathExtra, r.At)
	return nil
}
