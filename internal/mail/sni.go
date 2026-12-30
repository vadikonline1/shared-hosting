package mail

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Mail programs connect to the site's own name (mail.<domain>), so the
// servers need the site's certificate for it. The panel copies certificates
// to tls/<domain>.pem and lists the names in tls_names. Exim looks there for
// every connection; Dovecot needs the names in its configuration, which root
// writes (ApplyDovecotNames) from the same list, as data.

// Host is the name mail programs use for a domain.
func Host(domain string) string { return "mail." + domain }

// NameCert is a certificate for some server names.
type NameCert struct {
	Domain    string // names the files
	Names     []string
	Cert, Key string // paths
}

// SyncNames copies the certificates of the mail domains and drops the others.
func (d *Dir) SyncNames(certs []NameCert) error {
	var names bytes.Buffer
	keep := map[string]bool{"cert.pem": true, "key.pem": true}
	changed := false
	put := func(name string, b []byte) error {
		keep[name] = true
		p := filepath.Join(d.Path, "tls", name)
		if old, _ := os.ReadFile(p); bytes.Equal(old, b) {
			return nil
		}
		changed = true
		return writeFile(p, b)
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].Domain < certs[j].Domain })
	for _, c := range certs {
		if !domainRe.MatchString(c.Domain) {
			return fmt.Errorf("domeniu invalid %q", c.Domain)
		}
		cert, err := os.ReadFile(c.Cert)
		if err != nil {
			return err
		}
		key, err := os.ReadFile(c.Key)
		if err != nil {
			return err
		}
		if _, err := tls.X509KeyPair(cert, key); err != nil {
			return fmt.Errorf("certificat %s: %w", c.Domain, err)
		}
		if err := errors.Join(put(c.Domain+".key", key), put(c.Domain+".pem", cert)); err != nil {
			return err
		}
		for _, n := range c.Names {
			if !domainRe.MatchString(n) {
				return fmt.Errorf("domeniu invalid %q", n)
			}
			names.WriteString(n + ": " + c.Domain + "\n")
		}
	}
	list := filepath.Join(d.Path, "tls_names")
	if old, err := os.ReadFile(list); err != nil || !bytes.Equal(old, names.Bytes()) {
		changed = true
		if err := writeFile(list, names.Bytes()); err != nil {
			return err
		}
	}
	files, err := os.ReadDir(filepath.Join(d.Path, "tls"))
	if err != nil {
		return err
	}
	for _, f := range files {
		if n := f.Name(); !keep[n] && (strings.HasSuffix(n, ".pem") || strings.HasSuffix(n, ".key")) {
			if err := os.Remove(filepath.Join(d.Path, "tls", n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	if !changed {
		return nil
	}
	return d.Reload()
}

// Dovecot's files. The names are in one of their own, that both versions of
// our configuration include.
const (
	DovecotConf  = "/etc/dovecot/dovecot.conf"
	DovecotNames = "/etc/dovecot/hpanel-names.conf"
)

// dovecotNames is the configuration for the names in tls_names. What the
// panel wrote is checked again: only names, and only good certificates.
func dovecotNames(dir string, v24 bool) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, "tls_names"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	certOpt, keyOpt, from := "ssl_cert", "ssl_key", "<"
	if v24 {
		certOpt, keyOpt, from = "ssl_server_cert_file", "ssl_server_key_file", ""
	}
	var out bytes.Buffer
	out.WriteString("# hpanel: certificates of the hosted mail domains, written by \"hpanel mail-names\".\n")
	var seen []string
	for _, l := range strings.Split(string(b), "\n") {
		name, domain, ok := strings.Cut(l, ": ")
		if !ok || !domainRe.MatchString(name) || !domainRe.MatchString(domain) || slices.Contains(seen, name) {
			continue
		}
		cert, key := filepath.Join(dir, "tls", domain+".pem"), filepath.Join(dir, "tls", domain+".key")
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			continue // one bad certificate must not stop everybody's mail
		}
		seen = append(seen, name)
		fmt.Fprintf(&out, "local_name %s {\n  %s = %s%s\n  %s = %s%s\n}\n", name, certOpt, from, cert, keyOpt, from, key)
	}
	return out.Bytes(), nil
}

// ApplyDovecotNames (root) writes DovecotNames; a file that Dovecot refuses
// is put back as it was.
func ApplyDovecotNames(dir string) error {
	main, err := os.ReadFile(DovecotConf)
	if err != nil {
		return err
	}
	b, err := dovecotNames(dir, bytes.Contains(main, []byte("dovecot_config_version")))
	if err != nil {
		return err
	}
	old, oldErr := os.ReadFile(DovecotNames)
	if oldErr == nil && bytes.Equal(old, b) {
		return nil
	}
	write := func(b []byte) error {
		tmp := DovecotNames + ".new"
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, DovecotNames)
	}
	if err := write(b); err != nil {
		return err
	}
	if msg, err := exec.Command("doveconf", "-n").CombinedOutput(); err != nil {
		if oldErr == nil {
			_ = write(old)
		} else {
			_ = os.Remove(DovecotNames)
		}
		return fmt.Errorf("Dovecot refuză numele de server: %s", strings.TrimSpace(string(msg)))
	}
	return nil
}
