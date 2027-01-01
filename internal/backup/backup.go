// Package backup runs restic for hpanel. One restic repository per backup
// target (local directory, S3-compatible bucket or Google Drive through
// rclone); every site is a separate series of snapshots tagged site:<domain>.
// restic and rclone run as the panel user; credentials go through the
// environment of the child process only, never through files or argv.
package backup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config is the kind-specific part of a target, stored as JSON.
type Config struct {
	// local
	Path string `json:"path,omitempty"`
	// s3 (AWS, Backblaze B2 S3, Wasabi, MinIO, Cloudflare R2...)
	Endpoint  string `json:"endpoint,omitempty"` // e.g. s3.eu-central-1.amazonaws.com
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	Region    string `json:"region,omitempty"`
	AccessKey string `json:"access_key,omitempty"`
	SecretKey string `json:"secret_key,omitempty"`
	// gdrive (rclone "drive" backend)
	Folder string `json:"folder,omitempty"`
	Token  string `json:"token,omitempty"` // JSON printed by `rclone authorize "drive"`
}

type Target struct {
	Kind        string
	Config      Config
	Password    string
	KeepDaily   int
	KeepWeekly  int
	KeepMonthly int
	// Schedule: daily, odd (Mon/Wed/Fri), even (Tue/Thu/Sat), weekly (Sun).
	Schedule string
	// KeepLast > 0 keeps that many newest copies and replaces the
	// daily/weekly/monthly policy of older targets.
	KeepLast int
}

var (
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{2,62}$`)
	hostRe   = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
	pathRe   = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)
)

// Validate checks a target's settings before it is saved.
func (t *Target) Validate() error {
	c := &t.Config
	switch t.Kind {
	case "local":
		if !strings.HasPrefix(c.Path, "/") || strings.Contains(c.Path, "..") || !pathRe.MatchString(c.Path) {
			return errors.New("calea locală trebuie să fie absolută, ex: /var/backups/hpanel")
		}
	case "s3":
		if c.Endpoint == "" {
			c.Endpoint = "s3.amazonaws.com"
		}
		c.Endpoint = strings.TrimPrefix(strings.TrimPrefix(c.Endpoint, "https://"), "http://")
		if !hostRe.MatchString(c.Endpoint) || !bucketRe.MatchString(c.Bucket) || !pathRe.MatchString(c.Prefix) || strings.Contains(c.Prefix, "..") {
			return errors.New("endpoint, bucket sau prefix invalid")
		}
		if c.AccessKey == "" || c.SecretKey == "" {
			return errors.New("cheile S3 sunt obligatorii")
		}
	case "site":
		// archives in each site's backup/ directory: nothing to configure
	case "gdrive":
		if !pathRe.MatchString(c.Folder) || c.Folder == "" || strings.Contains(c.Folder, "..") {
			return errors.New("dosarul din Google Drive e obligatoriu (litere, cifre, ._-/)")
		}
		var tok map[string]any
		if json.Unmarshal([]byte(c.Token), &tok) != nil || tok["refresh_token"] == nil {
			return errors.New("tokenul Google Drive trebuie să fie JSON-ul afișat de `rclone authorize \"drive\"`")
		}
	default:
		return errors.New("tip de destinație necunoscut")
	}
	if t.Schedule != "" && DefaultKeep(t.Schedule) == 0 {
		return errors.New("programare necunoscută")
	}
	if t.KeepLast < 0 || t.KeepLast > 365 {
		return errors.New("numărul de copii păstrate trebuie să fie între 1 și 365")
	}
	if t.KeepLast > 0 {
		return nil
	}
	if t.KeepDaily < 0 || t.KeepWeekly < 0 || t.KeepMonthly < 0 || t.KeepDaily+t.KeepWeekly+t.KeepMonthly == 0 {
		return errors.New("păstrează cel puțin o copie (zilnică, săptămânală sau lunară)")
	}
	return nil
}

// Repo returns the restic repository string and the environment it needs.
func (t *Target) Repo() (string, []string) {
	c := t.Config
	env := []string{"RESTIC_PASSWORD=" + t.Password}
	switch t.Kind {
	case "s3":
		repo := "s3:https://" + c.Endpoint + "/" + c.Bucket
		if p := strings.Trim(c.Prefix, "/"); p != "" {
			repo += "/" + p
		}
		env = append(env, "AWS_ACCESS_KEY_ID="+c.AccessKey, "AWS_SECRET_ACCESS_KEY="+c.SecretKey)
		if c.Region != "" {
			env = append(env, "AWS_DEFAULT_REGION="+c.Region)
		}
		return repo, env
	case "gdrive":
		env = append(env, "RCLONE_CONFIG_HPGD_TYPE=drive", "RCLONE_CONFIG_HPGD_TOKEN="+c.Token)
		return "rclone:hpgd:" + strings.Trim(c.Folder, "/"), env
	}
	return c.Path, env
}

// Runner executes restic. Bin can be replaced in tests.
type Runner struct {
	Bin      string // restic binary, default "restic"
	CacheDir string
}

func (r *Runner) run(ctx context.Context, t *Target, args ...string) ([]byte, error) {
	out, errOut, err := r.output(ctx, t, args...)
	if err != nil {
		return out, resticErr(args[0], err, errOut)
	}
	return out, nil
}

func (r *Runner) output(ctx context.Context, t *Target, args ...string) (stdout, stderr []byte, err error) {
	bin := r.Bin
	if bin == "" {
		bin = "restic"
	}
	repo, env := t.Repo()
	cmd := exec.CommandContext(ctx, bin, append([]string{"--repo", repo}, args...)...)
	cmd.Env = append(append(baseEnv(), env...), "RESTIC_CACHE_DIR="+r.CacheDir)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	stdout, err = cmd.Output()
	return stdout, errOut.Bytes(), err
}

var retryRe = regexp.MustCompile(`(?m)^.* returned error, retrying after [^:]+: (.+)$`)

func resticErr(op string, err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	// It repeats the same reason until it gives up or is stopped.
	if all := retryRe.FindAllStringSubmatch(msg, -1); len(all) > 0 {
		msg = all[len(all)-1][1]
	}
	if len(msg) > 2000 {
		msg = msg[len(msg)-2000:]
	}
	return fmt.Errorf("restic %s: %v: %s", op, err, msg)
}

func baseEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Init creates the repository if it does not exist yet.
func (r *Runner) Init(ctx context.Context, t *Target) error {
	if _, err := r.run(ctx, t, "cat", "config"); err == nil {
		return nil
	} else if ctx.Err() != nil { // no time left for init, whose error would say nothing
		return fmt.Errorf("destinația nu răspunde sau refuză datele de acces: %w", err)
	}
	if t.Kind == "local" {
		if err := os.MkdirAll(t.Config.Path, 0o700); err != nil {
			return err
		}
	}
	_, err := r.run(ctx, t, "init")
	if err != nil && strings.Contains(err.Error(), "already") {
		return nil
	}
	return err
}

// Backup snapshots paths for one site and returns the snapshot id, with the
// files that could not be read (the snapshot has everything else).
func (r *Runner) Backup(ctx context.Context, t *Target, site string, paths, excludes []string) (string, []string, error) {
	args := []string{"backup", "--json", "--retry-lock", "30m", "--host", "hpanel", "--tag", "site:" + site}
	for _, e := range excludes {
		args = append(args, "--exclude", e)
	}
	out, errOut, err := r.output(ctx, t, append(args, paths...)...)
	var unread []string
	if err != nil {
		var x *exec.ExitError
		if !errors.As(err, &x) || x.ExitCode() != 3 { // 3: some files unreadable
			return "", nil, resticErr(args[0], err, errOut)
		}
		unread = unreadable(errOut)
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m struct {
			MessageType string `json:"message_type"`
			SnapshotID  string `json:"snapshot_id"`
		}
		if json.Unmarshal(sc.Bytes(), &m) == nil && m.MessageType == "summary" && m.SnapshotID != "" {
			return m.SnapshotID, unread, nil
		}
	}
	if err != nil {
		return "", nil, resticErr(args[0], err, errOut)
	}
	return "", nil, errors.New("restic nu a raportat un snapshot")
}

// unreadable lists the paths in restic's error messages, each once.
func unreadable(errOut []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(errOut))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m struct {
			MessageType string `json:"message_type"`
			Item        string `json:"item"`
		}
		if json.Unmarshal(sc.Bytes(), &m) == nil && m.MessageType == "error" && m.Item != "" && !slices.Contains(out, m.Item) {
			out = append(out, m.Item)
		}
		if len(out) >= 1000 {
			break
		}
	}
	return out
}

// Forget applies the retention policy to one site's snapshots and prunes.
func (r *Runner) Forget(ctx context.Context, t *Target, site string) error {
	if t.KeepLast > 0 {
		return r.ForgetKeep(ctx, t, site, t.KeepLast)
	}
	r.unlock(ctx, t)
	_, err := r.run(ctx, t, "forget", "--retry-lock", "30m", "--tag", "site:"+site, "--group-by", "tags",
		"--keep-daily", strconv.Itoa(t.KeepDaily), "--keep-weekly", strconv.Itoa(t.KeepWeekly),
		"--keep-monthly", strconv.Itoa(t.KeepMonthly), "--prune")
	return err
}

// unlock removes the locks left by a restic that was killed (a restart of the
// server during a backup); those in use stay. Without it nothing old could be
// deleted for the next half hour.
func (r *Runner) unlock(ctx context.Context, t *Target) { _, _ = r.run(ctx, t, "unlock") }

// ForgetKeep keeps only the newest keep snapshots of a site and prunes.
func (r *Runner) ForgetKeep(ctx context.Context, t *Target, site string, keep int) error {
	if keep < 1 {
		keep = 1
	}
	r.unlock(ctx, t)
	_, err := r.run(ctx, t, "forget", "--retry-lock", "30m", "--tag", "site:"+site, "--group-by", "tags",
		"--keep-last", strconv.Itoa(keep), "--prune")
	return err
}

type Snapshot struct {
	ID      string    `json:"id"`
	ShortID string    `json:"short_id"`
	Time    time.Time `json:"time"`
	Paths   []string  `json:"paths"`
}

var snapRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// ValidSnapshot reports whether id looks like a restic snapshot id.
func ValidSnapshot(id string) bool { return snapRe.MatchString(id) }

func (r *Runner) Snapshots(ctx context.Context, t *Target, site string) ([]Snapshot, error) {
	out, err := r.run(ctx, t, "snapshots", "--json", "--no-lock", "--tag", "site:"+site)
	if err != nil {
		return nil, err
	}
	var s []Snapshot
	if err := json.Unmarshal(out, &s); err != nil {
		return nil, err
	}
	// newest first
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
	return s, nil
}

// Restore extracts a snapshot under target (it keeps the original absolute
// paths below that directory).
func (r *Runner) Restore(ctx context.Context, t *Target, snapshot, target string) error {
	if !snapRe.MatchString(snapshot) {
		return errors.New("snapshot invalid")
	}
	_, err := r.run(ctx, t, "restore", snapshot, "--target", target, "--retry-lock", "30m")
	return err
}
