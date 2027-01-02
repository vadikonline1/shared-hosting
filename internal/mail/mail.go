// Package mail writes the files that Exim and Dovecot read for the virtual
// mail domains hosted by the panel. The panel never talks to either daemon:
// Exim looks the files up on every message and Dovecot re-reads the passwd
// file when it changes. Only a new TLS certificate needs a reload, requested
// through a trigger file watched by a root systemd path unit.
//
// Layout of Dir (owner hpanel, group hpmail, setgid, files 0640):
//
//	domains        one hosted mail domain per line           (Exim)
//	mailboxes      "user@domain:" per mailbox                 (Exim)
//	aliases        "user@domain: dest1, dest2"; also the       (Exim)
//	               forwarding of mailboxes
//	sendonly       "user@domain:" per mailbox that only sends (Exim)
//	copies_cc      "user@domain: a@b, c@d", copies of what    (Exim)
//	copies_bcc     a mailbox sends, visible or hidden
//	dkim_domains   "domain: domain" for domains with a key    (Exim)
//	dkim/<d>.key   DKIM private key                           (Exim)
//	passwd         Dovecot passwd-file with $6$ hashes        (Dovecot)
//	webmail        temporary passwords, mailboxes opened from  (Dovecot)
//	               the panel (webmail.go)
//	panel_key      the panel's login for sending (package notify)     (Exim)
//	noauth_to      who gets local mail sent without a login    (Exim)
//	               (package outmail)
//	tls/           certificate and key for IMAP/SMTP          (both)
//	tls_names      "mail.domain: domain" when tls/<domain>.pem (both)
//	               and .key are for clients asking for that name
package mail

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

type Dir struct {
	Path          string // e.g. /var/lib/hpanel-mail
	VmailDir      string // e.g. /var/vmail (mail store, owned by vmail)
	ReloadTrigger string // written to request a Dovecot/Exim reload
	Selector      string // DKIM selector, default "hpanel"
	Host          string // the server's name: its own mail is signed too
}

type Mailbox struct {
	Address string // user@domain, lower case
	Hash    string // $6$...
	QuotaMB int    // 0 = unlimited

	SendOnly bool     // mail to it is refused
	Forward  []string // incoming mail goes there
	KeepCopy bool     // and stays in the mailbox too
	Cc, Bcc  []string // get a copy of everything it sends
}

type Alias struct {
	Address string
	Dest    []string
}

func (d *Dir) selector() string {
	if d.Selector == "" {
		return "hpanel"
	}
	return d.Selector
}

// Selector returns the DKIM selector in use.
func (d *Dir) DKIMSelector() string { return d.selector() }

// dovecot24 reports whether the installed Dovecot is 2.4+, whose userdb
// field for quota has a different name.
func (d *Dir) dovecot24() bool {
	b, _ := os.ReadFile(filepath.Join(d.Path, "dovecot-version"))
	return !strings.HasPrefix(strings.TrimSpace(string(b)), "2.3")
}

var (
	localRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._+-]{0,62}[a-z0-9])?$`)
	// Same rule the panel uses for domains, kept local to avoid a cycle.
	domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// ValidLocal checks the part of an address before "@".
func ValidLocal(s string) error {
	if !localRe.MatchString(s) || strings.Contains(s, "..") {
		return fmt.Errorf("nume invalid %q: litere mici, cifre, . _ + -", s)
	}
	return nil
}

// ValidAddress checks a full address (used for alias destinations, which may
// be outside the server).
func ValidAddress(s string) error {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || len(s) > 254 || !domainRe.MatchString(domain) {
		return fmt.Errorf("adresă invalidă: %q", s)
	}
	if err := ValidLocal(local); err != nil {
		return fmt.Errorf("adresă invalidă: %q", s)
	}
	return nil
}

func line(s string) error {
	if strings.ContainsAny(s, ":\n\r\x00 \t,") {
		return fmt.Errorf("caracter nepermis în %q", s)
	}
	return nil
}

// Write replaces all lookup files and the Dovecot passwd file.
func (d *Dir) Write(domains []string, boxes []Mailbox, aliases []Alias) error {
	sort.Strings(domains)
	var dom, dk bytes.Buffer
	for _, n := range domains {
		if !domainRe.MatchString(n) {
			return fmt.Errorf("domeniu invalid %q", n)
		}
		dom.WriteString(n + "\n")
		if _, err := os.Stat(d.keyPath(n)); err == nil {
			dk.WriteString(n + ": " + n + "\n")
		}
	}
	// The server's own mail (alerts, login links) comes from its host name,
	// which is no mail domain.
	if d.Host != "" && !slices.Contains(domains, d.Host) {
		if _, err := os.Stat(d.keyPath(d.Host)); err == nil && domainRe.MatchString(d.Host) {
			dk.WriteString(d.Host + ": " + d.Host + "\n")
		}
	}
	quotaField := "userdb_quota_rule=*:storage=%dM"
	if d.dovecot24() {
		quotaField = "userdb_quota_storage_size=%dM"
	}
	list := func(b *bytes.Buffer, address string, dest []string) error {
		if len(dest) == 0 {
			return nil
		}
		for _, t := range dest {
			if err := ValidAddress(t); err != nil {
				return err
			}
		}
		b.WriteString(address + ": " + strings.Join(dest, ", ") + "\n")
		return nil
	}
	var mb, pw, al, so, cc, bcc bytes.Buffer
	for _, b := range boxes {
		if err := ValidAddress(b.Address); err != nil {
			return err
		}
		if !strings.HasPrefix(b.Hash, "$6$") || line(b.Hash) != nil {
			return fmt.Errorf("hash invalid pentru %s", b.Address)
		}
		if b.SendOnly {
			so.WriteString(b.Address + ":\n")
		} else {
			mb.WriteString(b.Address + ":\n")
			if fw := b.Forward; len(fw) > 0 {
				if b.KeepCopy {
					// Exim doesn't redirect an address to itself again: it
					// goes on to the mailbox.
					fw = append([]string{b.Address}, fw...)
				}
				if err := list(&al, b.Address, fw); err != nil {
					return err
				}
			}
		}
		if err := errors.Join(list(&cc, b.Address, b.Cc), list(&bcc, b.Address, b.Bcc)); err != nil {
			return err
		}
		// user:password:uid:gid:gecos:home:shell:extra
		extra := ""
		if b.QuotaMB > 0 {
			extra = fmt.Sprintf(quotaField, b.QuotaMB)
		}
		fmt.Fprintf(&pw, "%s:%s::::::%s\n", b.Address, b.Hash, extra)
	}
	for _, a := range aliases {
		if err := ValidAddress(a.Address); err != nil {
			return err
		}
		if err := list(&al, a.Address, a.Dest); err != nil {
			return err
		}
	}
	// passwd first: a mailbox must be able to log in before Exim routes to it.
	for _, f := range []struct {
		name string
		b    []byte
	}{{"passwd", pw.Bytes()}, {"copies_cc", cc.Bytes()}, {"copies_bcc", bcc.Bytes()}, {"sendonly", so.Bytes()}, {"aliases", al.Bytes()}, {"mailboxes", mb.Bytes()}, {"dkim_domains", dk.Bytes()}, {"domains", dom.Bytes()}} {
		if err := writeFile(filepath.Join(d.Path, f.name), f.b); err != nil {
			return err
		}
	}
	return nil
}

func writeFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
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

// PanelKeyFile is where the panel's login for Exim is.
func PanelKeyFile(dir string) string { return filepath.Join(dir, "panel_key") }

// PanelKey makes the login, unless there is one.
func (d *Dir) PanelKey() error {
	p := PanelKeyFile(d.Path)
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return nil
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k) // crypto/rand never fails
	return writeFile(p, fmt.Appendf(nil, "%x", k))
}

func (d *Dir) keyPath(domain string) string {
	return filepath.Join(d.Path, "dkim", domain+".key")
}

// GenerateDKIM creates a 2048-bit RSA key for domain (unless one exists) and
// returns the TXT record value to publish at <selector>._domainkey.<domain>.
func (d *Dir) GenerateDKIM(domain string) (string, error) {
	if !domainRe.MatchString(domain) {
		return "", fmt.Errorf("domeniu invalid %q", domain)
	}
	path := d.keyPath(domain)
	if b, err := os.ReadFile(path); err == nil {
		return dkimRecord(b)
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := writeFile(path, b); err != nil {
		return "", err
	}
	return dkimRecord(b)
}

// DKIMRecord returns the TXT value for an existing key.
func (d *Dir) DKIMRecord(domain string) (string, error) {
	b, err := os.ReadFile(d.keyPath(domain))
	if err != nil {
		return "", err
	}
	return dkimRecord(b)
}

func dkimRecord(pemBytes []byte) (string, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return "", errors.New("cheie DKIM invalidă")
	}
	k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		return "", err
	}
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", err
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub), nil
}

func (d *Dir) RemoveDKIM(domain string) error {
	if !domainRe.MatchString(domain) {
		return fmt.Errorf("domeniu invalid %q", domain)
	}
	err := os.Remove(d.keyPath(domain))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// mailboxDir is where Dovecot keeps one mailbox (mail_home).
func (d *Dir) mailboxDir(address string) (string, error) {
	if err := ValidAddress(address); err != nil {
		return "", err
	}
	local, domain, _ := strings.Cut(address, "@")
	if d.VmailDir == "" {
		return "", errors.New("vmail_dir nu e configurat")
	}
	return filepath.Join(d.VmailDir, domain, local), nil
}

// PrepareMailbox creates the mailbox home and Maildir before Dovecot first
// writes to it, group vmail and mode 2770: Dovecot copies these permissions
// to everything it creates inside, so the panel can later measure and remove
// the mailbox. (Left to itself Dovecot would create 0700 directories.)
func (d *Dir) PrepareMailbox(address string) error {
	dir, err := d.mailboxDir(address)
	if err != nil {
		return err
	}
	for _, p := range []string{filepath.Dir(dir), dir, filepath.Join(dir, "Maildir")} {
		if err := os.Mkdir(p, 0o770); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := os.Chmod(p, 0o770|os.ModeSetgid); err != nil {
			return err
		}
	}
	return nil
}

// RemoveMailbox deletes a mailbox's stored mail.
func (d *Dir) RemoveMailbox(address string) error {
	dir, err := d.mailboxDir(address)
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// RemoveDomain deletes the (empty) domain directory of the mail store.
func (d *Dir) RemoveDomain(domain string) error {
	if !domainRe.MatchString(domain) || d.VmailDir == "" {
		return fmt.Errorf("domeniu invalid %q", domain)
	}
	err := os.Remove(filepath.Join(d.VmailDir, domain))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Usage returns the bytes stored for a mailbox (0 if it was never used).
func (d *Dir) Usage(address string) int64 {
	dir, err := d.mailboxDir(address)
	if err != nil {
		return 0
	}
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() {
			if fi, err := e.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// SyncTLS copies the certificate used for IMAP/SMTP from cert/key when it
// changed, and requests a reload.
func (d *Dir) SyncTLS(cert, key string) error {
	c, err := os.ReadFile(cert)
	if err != nil {
		return err
	}
	k, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	dstC, dstK := filepath.Join(d.Path, "tls", "cert.pem"), filepath.Join(d.Path, "tls", "key.pem")
	oc, _ := os.ReadFile(dstC)
	ok, _ := os.ReadFile(dstK)
	if bytes.Equal(oc, c) && bytes.Equal(ok, k) {
		return nil
	}
	if err := writeFile(dstK, k); err != nil {
		return err
	}
	if err := writeFile(dstC, c); err != nil {
		return err
	}
	return d.Reload()
}

// Reload asks the root path unit to reload Dovecot and Exim.
func (d *Dir) Reload() error {
	if d.ReloadTrigger == "" {
		return nil
	}
	return os.WriteFile(d.ReloadTrigger, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
}
