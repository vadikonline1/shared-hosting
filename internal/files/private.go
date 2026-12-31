package files

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strings"
	"time"
)

// Secret files. PublicDir is what the web server serves; PrivateDir is next
// to it and is never served. A secret found in PublicDir moves to
// MovedDir/<same path>, and a symbolic link stays in its place, so the
// application goes on reading it by the old path. The web server follows the
// link but has no access to PrivateDir (see PreparePrivate), so a visitor
// gets a 403.
const (
	PublicDir  = "public_html"
	PrivateDir = "private_html"
	MovedDir   = PrivateDir + "/din_public"
	// ReplacedDir keeps the older copy when a new one takes its place.
	ReplacedDir = PrivateDir + "/inlocuite"
)

const (
	sniffBytes   = 64 << 10
	maxSweepSeen = 500000 // entries looked at in one sweep
)

// Not searched: other people's code (its test keys and sample dumps are not
// this site's secrets) and Git's own directory, which the web server refuses.
var sweepSkipDirs = map[string]bool{
	"node_modules": true, "vendor": true, ".git": true, ".svn": true, ".hg": true,
	"wp-admin": true, "wp-includes": true, ".well-known": true,
}

var (
	envRe       = regexp.MustCompile(`\.env(\.[^/]+)?$`)
	envCodeRe   = regexp.MustCompile(`\.([cm]?[jt]s|css|html?|map)$`) // env.js and the like, loaded by the browser
	sampleRe    = regexp.MustCompile(`\.(example|sample|dist|template|tpl|defaults?)$`)
	keyStoreRe  = regexp.MustCompile(`\.(p12|pfx|jks|keystore|ppk|kdbx)$`)
	keyNameRe   = regexp.MustCompile(`(^id_(rsa|dsa|ecdsa|ed25519)|\.(pem|key|crt|ovpn))$`)
	phpBackupRe = regexp.MustCompile(`(conf|config|settings|database|db|secrets?|credentials?|local|parameters)[^/]*\.(php|inc)(~|[._-](bak|backup|old|orig|save|swp|copy|txt|[0-9]+))$`)
	dumpRe      = regexp.MustCompile(`\.sql(\.gz)?$`)
	dumpHeadRe  = regexp.MustCompile(`(?i)-- (MySQL dump|MariaDB dump|phpMyAdmin SQL Dump|PostgreSQL database( cluster)? dump|Adminer [0-9]|Dumping data for table|HeidiSQL|Host: )`)
)

// SecretReason says why a file in PublicDir must not be public ("" = it is
// fine). head returns the start of its content and is called only for names
// that need it. PHP files are never secrets by name: the server runs them
// instead of showing them, and moving one would change its __DIR__.
func SecretReason(name string, head func() []byte) string {
	n := strings.ToLower(name)
	switch {
	case strings.HasSuffix(n, ".php"):
		return ""
	case sampleRe.MatchString(n):
		return ""
	case envRe.MatchString(n) && !envCodeRe.MatchString(n):
		return "variabile de mediu (.env)"
	case n == ".pgpass" || n == ".my.cnf" || n == ".netrc" || n == ".git-credentials":
		return "parole de acces"
	case keyStoreRe.MatchString(n):
		return "cheie privată"
	case phpBackupRe.MatchString(n):
		return "copie a unei configurații PHP"
	case keyNameRe.MatchString(n):
		if hasPrivateKey(head()) {
			return "cheie privată"
		}
	case n == "auth.json":
		if b := head(); bytes.Contains(b, []byte(`"http-basic"`)) || bytes.Contains(b, []byte(`-oauth"`)) || bytes.Contains(b, []byte(`"bearer"`)) || bytes.Contains(b, []byte(`"gitlab-token"`)) {
			return "tokenuri Composer"
		}
	case n == ".npmrc":
		if b := head(); bytes.Contains(b, []byte("_authToken")) || bytes.Contains(b, []byte("_password")) {
			return "token npm"
		}
	case strings.HasSuffix(n, ".json"):
		if b := head(); bytes.Contains(b, []byte(`"private_key"`)) && hasPrivateKey(b) {
			return "cont de serviciu cu cheie privată"
		}
	case dumpRe.MatchString(n):
		b := head()
		if strings.HasSuffix(n, ".gz") {
			b = gunzipHead(b)
		}
		if dumpHeadRe.Match(b) {
			return "copie a unei baze de date"
		}
	}
	return ""
}

func hasPrivateKey(b []byte) bool {
	return bytes.Contains(b, []byte("-----BEGIN")) && bytes.Contains(b, []byte("PRIVATE KEY-----"))
}

func gunzipHead(b []byte) []byte {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(zr, sniffBytes)) // cut short: only the start is needed
	return out
}

// HasSecret reports whether p is a secret inside PublicDir.
func (f *FM) HasSecret(p string) bool {
	p = Clean(p)
	if !strings.HasPrefix(p, PublicDir+"/") {
		return false
	}
	fi, err := f.root.Lstat(p)
	return err == nil && fi.Mode().IsRegular() &&
		SecretReason(path.Base(p), func() []byte { return f.head(p) }) != ""
}

func (f *FM) head(p string) []byte {
	in, err := f.root.OpenFile(p, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(bufio.NewReader(in), sniffBytes))
	return b
}

// LinkTarget is what the link left at PublicDir/<rel> points to.
func LinkTarget(rel string) string {
	return strings.Repeat("../", strings.Count(rel, "/")+1) + MovedDir + "/" + rel
}

// IsMovedLink reports whether target, read from a link at p, is the one a
// moved secret leaves behind. p may lie deeper (restore-…/files/public_html/…).
func IsMovedLink(p, target string) bool {
	parts := strings.Split(Clean(p), "/")
	for i, s := range parts[:len(parts)-1] {
		if s == PublicDir && target == LinkTarget(strings.Join(parts[i+1:], "/")) {
			return true
		}
	}
	return false
}

// cloudLinkRe is a link that OpenCloud makes between two of its own files.
var cloudLinkRe = regexp.MustCompile(`^((?:\.\./)*)([\w.\-]*[\w\-][\w.\-]*(?:/[\w.\-]*[\w\-][\w.\-]*)*)$`)

// KeptLink reports whether archives keep the link at p: those of moved
// secrets, and those in the data directory of an OpenCloud that stay in it.
// Without them it would not find its folders again.
func KeptLink(p, target string) bool {
	if IsMovedLink(p, target) {
		return true
	}
	_, rel, ok := strings.Cut("/"+Clean(p), "/opencloud/data/")
	m := cloudLinkRe.FindStringSubmatch(target)
	return ok && m != nil && len(m[1])/3 <= strings.Count(rel, "/")
}

// MovedLink reports whether PublicDir/<rel> is the link of a moved secret.
func (f *FM) MovedLink(rel string) bool {
	t, err := f.root.Readlink(path.Join(PublicDir, rel))
	return err == nil && t == LinkTarget(rel)
}

// Moved is one secret taken out of PublicDir.
type Moved struct {
	Path   string // relative to PublicDir
	Reason string
	// Replaced is where the copy that was private before went ("" = none).
	Replaced string
}

// Sweep moves every secret in PublicDir to MovedDir. Paths (relative to
// PublicDir) for which keep returns true stay. A file that cannot be moved
// does not stop the others; the errors are returned together.
func (f *FM) Sweep(keep func(rel string) bool, now time.Time) ([]Moved, error) {
	var out []Moved
	var errs []error
	seen := 0
	err := fs.WalkDir(f.root.FS(), PublicDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == PublicDir {
				return err
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil // removed meanwhile, or unreadable
		}
		if seen++; seen > maxSweepSeen {
			errs = append(errs, fmt.Errorf("căutarea s-a oprit după %d fișiere", maxSweepSeen))
			return fs.SkipAll
		}
		if d.IsDir() {
			if p != PublicDir && sweepSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		reason := SecretReason(d.Name(), func() []byte { return f.head(p) })
		if reason == "" {
			return nil
		}
		rel := strings.TrimPrefix(p, PublicDir+"/")
		if keep != nil && keep(rel) {
			return nil
		}
		m, err := f.moveSecret(rel, now)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fmt.Errorf("%s: %w", rel, err))
			}
			return nil
		}
		m.Reason = reason
		out = append(out, m)
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}

func (f *FM) moveSecret(rel string, now time.Time) (Moved, error) {
	src, dst := path.Join(PublicDir, rel), path.Join(MovedDir, rel)
	m := Moved{Path: rel}
	if err := f.root.MkdirAll(path.Dir(dst), 0o770); err != nil {
		return m, err
	}
	// A copy moved earlier: the application was reading the file in
	// PublicDir, so that one is current. The older one is kept.
	if _, err := f.root.Lstat(dst); err == nil {
		old := path.Join(ReplacedDir, now.Format("20060102-150405.000"), rel)
		if err := f.root.MkdirAll(path.Dir(old), 0o770); err != nil {
			return m, err
		}
		if err := f.root.Rename(dst, old); err != nil {
			return m, err
		}
		m.Replaced = old
	}
	tmp := path.Join(path.Dir(src), fmt.Sprintf(".hpanel-link-%d", now.UnixNano()))
	if err := f.root.Symlink(LinkTarget(rel), tmp); err != nil {
		return m, err
	}
	// A second name in MovedDir, then the link over the first: the path in
	// PublicDir works at every moment. The kernel may refuse a second name
	// for another user's file (fs.protected_hardlinks): then two renames.
	if err := f.root.Link(src, dst); err != nil {
		if err := f.root.Rename(src, dst); err != nil {
			_ = f.root.Remove(tmp)
			return m, err
		}
	}
	if err := f.root.Rename(tmp, src); err != nil {
		_ = f.root.Remove(tmp)
		return m, err
	}
	return m, nil
}

// Unmove puts a moved secret back in PublicDir, in place of its link.
func (f *FM) Unmove(rel string) error {
	rel = Clean(rel)
	src, dst := path.Join(MovedDir, rel), path.Join(PublicDir, rel)
	if _, err := f.root.Lstat(src); err != nil {
		return errors.New("fișierul nu mai e în " + MovedDir)
	}
	if _, err := f.root.Lstat(dst); err == nil && !f.MovedLink(rel) {
		return errors.New("există deja alt fișier la " + dst)
	}
	if err := f.root.MkdirAll(path.Dir(dst), 0o775); err != nil {
		return err
	}
	return f.root.Rename(src, dst)
}

// Relink puts back the link of a moved secret, if nothing is in its place.
func (f *FM) Relink(rel string) error {
	rel = Clean(rel)
	if _, err := f.root.Lstat(path.Join(MovedDir, rel)); err != nil {
		return errors.New("fișierul nu mai e în " + MovedDir)
	}
	dst := path.Join(PublicDir, rel)
	if err := f.root.MkdirAll(path.Dir(dst), 0o775); err != nil {
		return err
	}
	return f.root.Symlink(LinkTarget(rel), dst)
}

// RebaseSecret follows a secret whose directory in PublicDir was renamed:
// its file goes from MovedDir/<from> to MovedDir/<to>, and the link now at
// PublicDir/<at> leads there. A file or link that is gone is no error.
func (f *FM) RebaseSecret(from, to, at string) error {
	src, dst := path.Join(MovedDir, from), path.Join(MovedDir, to)
	if _, err := f.root.Lstat(src); err == nil {
		if err := f.root.MkdirAll(path.Dir(dst), 0o770); err != nil {
			return err
		}
		if err := f.root.Rename(src, dst); err != nil {
			return err
		}
	}
	link := path.Join(PublicDir, at)
	if t, err := f.root.Readlink(link); err != nil || t != LinkTarget(from) {
		return nil
	}
	if err := f.root.Remove(link); err != nil {
		return err
	}
	return f.root.Symlink(LinkTarget(to), link)
}

// PreparePrivate creates PrivateDir and closes it to everyone but the panel,
// the site's user and readers (more users that may read it). With siteUser ""
// (all sites share one user, also used by the web server) only its mode is
// set, and the web server's rules refuse the links left in PublicDir.
func (f *FM) PreparePrivate(siteUser string, readers ...string) error {
	if fi, err := f.root.Lstat(PrivateDir); err != nil {
		if err := f.root.Mkdir(PrivateDir, 0o770); err != nil {
			return err
		}
	} else if !fi.IsDir() {
		return errors.New(PrivateDir + " nu e un director")
	}
	err := f.closePrivate(siteUser, readers)
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		return err
	}
	// Made by the site's user (terminal, PHP): only an owner may change the
	// access list, so its content moves to a directory of the panel's.
	aside := fmt.Sprintf("tmp/.%s-%d", PrivateDir, time.Now().UnixNano())
	if err := f.root.Rename(PrivateDir, aside); err != nil {
		return err
	}
	if err := f.root.Mkdir(PrivateDir, 0o770); err != nil {
		_ = f.root.Rename(aside, PrivateDir)
		return err
	}
	err = f.closePrivate(siteUser, readers)
	ents, rerr := f.ReadDir(aside)
	if rerr != nil {
		return errors.Join(err, rerr)
	}
	for _, e := range ents {
		err = errors.Join(err, f.root.Rename(aside+"/"+e.Name(), PrivateDir+"/"+e.Name()))
	}
	return errors.Join(err, f.root.Remove(aside))
}

func (f *FM) closePrivate(siteUser string, readers []string) error {
	// By descriptor: the site's user can replace the directory with a link
	// at any moment, and the panel owns directories of other sites too.
	d, err := f.root.Open(PrivateDir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Chmod(0o770 | fs.ModeSetgid); err != nil {
		return err
	}
	if siteUser == "" {
		return nil
	}
	acl := []string{"u::rwx", "g::rwx", "o::---", "m::rwx", "u:" + siteUser + ":rwx", fmt.Sprintf("u:%d:rwx", os.Getuid())}
	for _, r := range readers {
		acl = append(acl, "u:"+r+":r-x")
	}
	for _, a := range acl[:len(acl):len(acl)] {
		acl = append(acl, "d:"+a)
	}
	c := exec.Command("setfacl", "--set", strings.Join(acl, ","), "--", "/proc/self/fd/3")
	c.ExtraFiles = []*os.File{d}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("setfacl %s: %v %s", PrivateDir, err, bytes.TrimSpace(out))
	}
	return nil
}
