// Package certscan finds the certificates kept in files on the server, such
// as those of other programs or uploaded by hand. Root runs the scan (most
// are readable only by their owner) and writes what is public about them:
// names, issuer, dates and where they are. Keys are never opened, only
// looked for by name.
package certscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Cert is one certificate and the files that hold it.
type Cert struct {
	Paths       []string  `json:"paths"`
	Name        string    `json:"name"`
	Hosts       []string  `json:"hosts,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	SelfSigned  bool      `json:"self_signed,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"` // SHA-256
}

// Report is the outcome of a scan.
type Report struct {
	At        time.Time `json:"at"`
	Certs     []Cert    `json:"certs"`
	Truncated bool      `json:"truncated,omitempty"` // too much to look at
}

// Scanner says where to look.
type Scanner struct {
	Roots []string
	// Skip are absolute directories left out: the panel's own certificates
	// (it knows them already), containers, backups.
	Skip []string
}

// Default is what a server is scanned for.
func Default() *Scanner {
	return &Scanner{
		// The sites last: one full of files must not hide the system's.
		Roots: []string{"/etc", "/usr/local", "/opt", "/srv", "/root", "/var", "/home"},
		Skip: []string{
			"/var/lib/hpanel", "/var/lib/hpanel-mail", "/var/lib/hpanel-state", "/opt/hpanel", "/srv/hpanel",
			"/var/backups", "/var/cache", "/var/log", "/var/tmp", "/var/vmail", "/var/run", "/var/lock",
			"/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/mysql", "/var/lib/postgresql", "/var/lib/pgsql",
			"/etc/ca-certificates", "/etc/pki/ca-trust", "/etc/pki/rpm-gpg", "/etc/pki/fwupd", "/etc/pki/fwupd-metadata",
			"/etc/letsencrypt/archive", // old versions; live/ links to the current ones
		},
	}
}

// Directories of libraries and sample data, whose certificates serve nobody.
var skipNames = map[string]bool{
	"node_modules": true, "vendor": true, "site-packages": true, "dist-packages": true, "venv": true, ".venv": true, ".git": true,
	"test": true, "tests": true, "testdata": true, "examples": true, "fixtures": true, "cache": true, ".cache": true, ".cargo": true,
	".rustup": true, ".npm": true, "docker": true, "containers": true, "backups": true, "tmp": true,
}

var exts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true}

const (
	maxFile    = 256 << 10
	maxCerts   = 2000
	maxPerTop  = 200 // under one directory of a root, e.g. one site
	maxEntries = 5_000_000
	maxHosts   = 50
)

// Scan looks through the roots.
func (s *Scanner) Scan(ctx context.Context) Report {
	r := Report{At: time.Now()}
	index := map[string]int{}
	perTop := map[string]int{}
	entries := 0
	stop := errors.New("stop")
	for _, root := range s.Roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable or gone: the rest still counts
			}
			if entries++; entries > maxEntries || len(r.Certs) >= maxCerts || ctx.Err() != nil {
				r.Truncated = true
				return stop
			}
			if d.IsDir() {
				if p != root && skipNames[d.Name()] || slices.Contains(s.Skip, p) {
					return filepath.SkipDir
				}
				return nil
			}
			if !exts[strings.ToLower(filepath.Ext(p))] || strings.ContainsFunc(p, unicode.IsControl) {
				return nil
			}
			// The system's own authorities are links; a certificate put
			// there by hand is a file.
			if d.Type()&fs.ModeSymlink != 0 && strings.HasPrefix(p, "/etc/ssl/certs/") {
				return nil
			}
			top, _, _ := strings.Cut(strings.TrimPrefix(p, root+"/"), "/")
			top = root + "/" + top
			if perTop[top] >= maxPerTop {
				r.Truncated = true
				return nil
			}
			c, ok := read(p)
			if !ok {
				return nil
			}
			perTop[top]++
			if i, ok := index[c.Fingerprint]; ok {
				if len(r.Certs[i].Paths) < 10 {
					r.Certs[i].Paths = append(r.Certs[i].Paths, p)
				}
				return nil
			}
			index[c.Fingerprint] = len(r.Certs)
			r.Certs = append(r.Certs, c)
			return nil
		})
		if err != nil {
			break
		}
	}
	return r
}

// read returns the certificate a file presents: its first one. Certificates
// of authorities count only next to a key, when they are somebody's
// self-signed certificate and not a trust list.
func read(p string) (Cert, bool) {
	// Sites own some of these files: no waiting on a pipe or a device.
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return Cert{}, false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return Cert{}, false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return Cert{}, false
	}
	der, withKey := b, false
	if bytes.Contains(b, []byte("-----BEGIN ")) {
		der = nil
		for blk, rest := pem.Decode(b); blk != nil; blk, rest = pem.Decode(rest) {
			if blk.Type == "CERTIFICATE" && der == nil {
				der = blk.Bytes
			}
			withKey = withKey || strings.HasSuffix(blk.Type, "PRIVATE KEY")
		}
	}
	x, err := x509.ParseCertificate(der)
	if err != nil || x.IsCA && !withKey && !hasKey(p) {
		return Cert{}, false
	}
	sum := sha256.Sum256(x.Raw)
	c := Cert{
		Paths: []string{p}, SelfSigned: bytes.Equal(x.RawIssuer, x.RawSubject),
		NotBefore: x.NotBefore, NotAfter: x.NotAfter, Fingerprint: hex.EncodeToString(sum[:]),
	}
	for _, h := range x.DNSNames {
		c.Hosts = append(c.Hosts, clean(h))
	}
	for _, ip := range x.IPAddresses {
		c.Hosts = append(c.Hosts, ip.String())
	}
	if len(c.Hosts) > maxHosts {
		c.Hosts = c.Hosts[:maxHosts]
	}
	c.Issuer = clean(x.Issuer.CommonName)
	if len(x.Issuer.Organization) > 0 {
		c.Issuer = clean(x.Issuer.Organization[0])
	}
	if c.Name = clean(x.Subject.CommonName); c.Name == "" && len(c.Hosts) > 0 {
		c.Name = c.Hosts[0]
	}
	if c.Name == "" {
		c.Name = filepath.Base(p)
	}
	return c, true
}

// hasKey looks for the key that goes with a certificate file.
func hasKey(p string) bool {
	dir, base := filepath.Split(p)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	names := []string{stem + ".key", stem + ".key.pem", stem + "-key.pem", stem + "_key.pem", "privkey.pem", "key.pem", "server.key"}
	for _, d := range []string{dir, filepath.Join(dir, "..", "private"), filepath.Join(dir, "private")} {
		for _, n := range names {
			if _, err := os.Lstat(filepath.Join(d, n)); err == nil {
				return true
			}
		}
	}
	return false
}

// clean makes a name from a certificate safe to show and to mail.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100]) + "…"
	}
	return strings.TrimSpace(s)
}

// Write saves the report for the panel.
func (r Report) Write(path string) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".certs-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(0o640)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load reads the last report (the zero one when there is none).
func Load(path string) (Report, error) {
	var r Report
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}
