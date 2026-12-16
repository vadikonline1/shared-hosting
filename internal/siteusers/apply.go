package siteusers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Applier is the root side.
type Applier struct {
	Spool  string // requests written by the panel
	Result string // results for the panel (root-owned, group hpanel)
	Root   string // /home
	// Legacy is the old shared sites directory (/home/hpsites): an existing
	// site directory there is moved to Root on create.
	Legacy string
	// LegacyUser owned the files PHP created before (hpsites); they pass
	// to the site user.
	LegacyUser string
	PanelUser  string   // hpanel: full access through ACLs
	WebUsers   []string // OLS workers (lswrkr, hpsites): read access
	AppsUser   string   // hpapps: may traverse the site directory
	ResultGid  int      // group of the result file (-1 = unchanged)
	// Run executes useradd/userdel/setfacl/pkill (exec.Command when nil).
	Run func(name string, args ...string) error
}

func (a *Applier) run(name string, args ...string) error {
	if a.Run != nil {
		return a.Run(name, args...)
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Apply runs every pending request and removes it.
func (a *Applier) Apply() error {
	ents, err := os.ReadDir(a.Spool)
	if err != nil {
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	results := readResults(a.Result)
	for i, e := range ents {
		p := filepath.Join(a.Spool, e.Name())
		if i >= 50 {
			os.Remove(p)
			continue
		}
		r, err := readRequest(p)
		os.Remove(p)
		if err == nil {
			err = r.Validate()
		}
		if err == nil {
			if r.Op == "create" {
				err = a.Create(r)
			} else {
				err = a.Delete(r)
			}
		}
		res := Result{Time: time.Now(), Op: r.Op, Domain: r.Domain, User: r.User()}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	if len(results) > 50 {
		results = results[len(results)-50:]
	}
	b, _ := json.Marshal(results)
	tmp := a.Result + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if a.ResultGid >= 0 {
		_ = os.Chown(tmp, 0, a.ResultGid)
	}
	return os.Rename(tmp, a.Result)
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
	return r, json.Unmarshal(b, &r)
}

func nologin() string {
	for _, p := range []string{"/usr/sbin/nologin", "/sbin/nologin"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "/bin/false"
}

// lookupOwn finds the site user; it must be ours (home = the site dir).
func lookupOwn(name, home string) (*user.User, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	if filepath.Clean(u.HomeDir) != filepath.Clean(home) {
		return nil, fmt.Errorf("utilizatorul %s există deja cu alt director (%s)", name, u.HomeDir)
	}
	if u.Uid == "0" {
		return nil, errors.New("utilizator root refuzat")
	}
	return u, nil
}

// Create makes the site user and its directory, moving a legacy directory
// over and handing it to the user. Safe to run again.
func (a *Applier) Create(r Request) error {
	name, home := r.User(), filepath.Join(a.Root, r.Domain)
	if !ValidUser(name) || !within(a.Root, home) {
		return errors.New("cerere invalidă")
	}
	u, err := lookupOwn(name, home)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		if err := a.run("useradd", "--system", "--user-group", "--home-dir", home, "--no-create-home",
			"--shell", nologin(), "--comment", "hpanel "+r.Domain, "--", name); err != nil {
			return err
		}
		u, err = lookupOwn(name, home)
	}
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	fi, err := os.Lstat(home)
	switch {
	case os.IsNotExist(err):
		legacy := ""
		if a.Legacy != "" {
			legacy = filepath.Join(a.Legacy, r.Domain)
		}
		if lfi, lerr := os.Lstat(legacy); legacy != "" && lerr == nil && lfi.IsDir() {
			if err := os.Rename(legacy, home); err != nil {
				return fmt.Errorf("mutarea %s: %w", legacy, err)
			}
		} else if err := os.Mkdir(home, 0o750); err != nil {
			return err
		}
	case err != nil:
		return err
	case !fi.IsDir():
		return fmt.Errorf("%s nu e un director", home)
	}
	if err := os.Lchown(home, uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(home, 0o750|os.ModeSetgid); err != nil {
		return err
	}
	a.handOver(home, uid, gid)
	return a.acls(home, name)
}

// handOver gives the site user what the shared sites user owned, and the
// site's group to everything (symlinks are changed, never followed).
func (a *Applier) handOver(home string, uid, gid int) {
	oldUID, oldGID := -1, -1
	if a.LegacyUser != "" {
		if lu, err := user.Lookup(a.LegacyUser); err == nil {
			oldUID, _ = strconv.Atoi(lu.Uid)
			oldGID, _ = strconv.Atoi(lu.Gid)
		}
	}
	_ = filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == home {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		newUID, newGID := -1, -1
		if oldUID >= 0 && int(st.Uid) == oldUID {
			newUID = uid
		}
		if int(st.Gid) != gid && (oldGID < 0 || int(st.Gid) == oldGID || int(st.Uid) == oldUID) {
			newGID = gid
		}
		if newUID >= 0 || newGID >= 0 {
			_ = os.Lchown(p, newUID, newGID)
		}
		return nil
	})
}

func (a *Applier) acls(home, name string) error {
	spec := []string{"u:" + name + ":rwX", "g:" + name + ":rwX", "m::rwX",
		"d:u:" + name + ":rwX", "d:g:" + name + ":rwX", "d:m::rwX"}
	if a.PanelUser != "" {
		spec = append(spec, "u:"+a.PanelUser+":rwX", "d:u:"+a.PanelUser+":rwX")
	}
	for _, w := range a.WebUsers {
		if _, err := user.Lookup(w); err == nil {
			spec = append(spec, "u:"+w+":rX", "d:u:"+w+":rX")
		}
	}
	if err := a.run("setfacl", "-R", "-P", "-m", strings.Join(spec, ","), "--", home); err != nil {
		return err
	}
	if a.AppsUser != "" {
		if _, err := user.Lookup(a.AppsUser); err == nil {
			// Only through the top directory, to its app/ and data/ (their
			// own ACLs are set by the panel).
			return a.run("setfacl", "-m", "u:"+a.AppsUser+":x", "--", home)
		}
	}
	return nil
}

// Delete removes the site directory and its user.
func (a *Applier) Delete(r Request) error {
	name, home := r.User(), filepath.Join(a.Root, r.Domain)
	if !ValidUser(name) || !within(a.Root, home) {
		return errors.New("cerere invalidă")
	}
	_, uerr := lookupOwn(name, home)
	var unknown user.UnknownUserError
	if uerr != nil && !errors.As(uerr, &unknown) {
		return uerr
	}
	if fi, err := os.Lstat(home); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%s nu e un director", home)
		}
		if err := os.RemoveAll(home); err != nil {
			return err
		}
	}
	if uerr == nil {
		_ = a.run("pkill", "-KILL", "-u", name)
		if err := a.run("userdel", "--", name); err != nil {
			return err
		}
	}
	return nil
}
