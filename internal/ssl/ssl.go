// Package ssl issues free certificates (Let's Encrypt, ZeroSSL) with acme.sh, which the
// installer places in the panel user's data directory. acme.sh runs as the
// panel user, both here and from that user's own crontab for renewals.
package ssl

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

type Issuer interface {
	Issue(ctx context.Context, domains []string, certFile, keyFile string, opt Options) error
	// Forget stops the renewals of a certificate (by its first domain).
	Forget(domain string) error
}

// The free certificate authorities, by their acme.sh server name.
const (
	LetsEncrypt = "letsencrypt"
	ZeroSSL     = "zerossl"
)

// CAName is the authority's name as people know it.
func CAName(ca string) string {
	if ca == ZeroSSL {
		return "ZeroSSL"
	}
	return "Let's Encrypt"
}

// Options selects the challenge. With a Cloudflare token the DNS-01
// challenge is used (works behind the orange cloud and for wildcards);
// otherwise HTTP-01 through the shared challenge directory.
type Options struct {
	CloudflareToken string
	// CA is LetsEncrypt (also when empty) or ZeroSSL.
	CA string
	// Email is the contact of the account at the authority; ZeroSSL
	// refuses to open one without it. Empty: AcmeSh.Email.
	Email string
	// Force issues again even when acme.sh thinks the current certificate
	// is still good (another authority, expiry close).
	Force bool
}

type AcmeSh struct {
	Home         string // acme.sh install dir
	Email        string
	ChallengeDir string // <webroot>/.well-known/acme-challenge
	ReloadCmd    string // run by acme.sh after install and every renewal
}

func (a *AcmeSh) bin() string { return filepath.Join(a.Home, "acme.sh") }

func (a *AcmeSh) run(ctx context.Context, env []string, args ...string) (string, error) {
	base := []string{"--home", a.Home, "--config-home", filepath.Join(a.Home, "data")}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(ctx, a.bin(), append(base, args...)...)
	cmd.Env = append(append(os.Environ(), "LE_WORKING_DIR="+a.Home), env...)
	// Its subshells and curl too: a stopped acme.sh must not go on beside
	// the next one.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	out := &watcher{stop: stop}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	return out.buf.String(), err
}

// lost is what acme.sh prints when it has already failed (a DNS record it
// couldn't add) but keeps asking an empty address, for 6 minutes.
const lost = "Cannot make POST request to ,"

// watcher collects the output and stops the command once it is lost.
type watcher struct {
	buf  bytes.Buffer // not embedded: its ReadFrom would bypass Write
	stop func()
}

func (w *watcher) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	// The line may have come in pieces.
	if b := w.buf.Bytes(); bytes.Contains(b[max(0, len(b)-n-len(lost)):], []byte(lost)) {
		w.stop()
	}
	return n, err
}

// Issue gets one certificate for all domains (HTTP-01 through the shared
// challenge directory) and installs it at certFile/keyFile.
func (a *AcmeSh) Issue(ctx context.Context, domains []string, certFile, keyFile string, opt Options) error {
	if len(domains) == 0 {
		return fmt.Errorf("niciun domeniu")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	ca, email := opt.CA, opt.Email
	if ca == "" {
		ca = LetsEncrypt
	}
	if email == "" {
		email = a.Email
	}
	// ec-384: since 2026 acme.sh refuses ec-256 unless forced.
	args := []string{"--issue", "--server", ca, "--keylength", "ec-384"}
	if email != "" {
		args = append(args, "-m", email)
	}
	if opt.Force {
		args = append(args, "--force")
	}
	var env []string
	if opt.CloudflareToken != "" {
		// acme.sh stores the token in its account config for renewals.
		args = append(args, "--dns", "dns_cf")
		env = append(env, "CF_Token="+opt.CloudflareToken)
	} else {
		args = append(args, "-w", filepath.Dir(filepath.Dir(a.ChallengeDir)))
	}
	for _, d := range domains {
		args = append(args, "-d", d)
	}
	if out, err := a.run(ctx, env, args...); err != nil && !strings.Contains(out, "Skipping. Next renewal time") {
		log.Printf("acme.sh issue %s (%s): %v\n%s", domains[0], ca, err, out)
		return fmt.Errorf("%s: %s", CAName(ca), reason(ctx, out, err))
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	out, err := a.run(ctx, nil, "--install-cert", "-d", domains[0], "--ecc",
		"--fullchain-file", certFile, "--key-file", keyFile, "--reloadcmd", a.ReloadCmd)
	if err != nil {
		log.Printf("acme.sh install-cert %s: %v\n%s", domains[0], err, out)
		return fmt.Errorf("instalarea certificatului: %s", reason(ctx, out, err))
	}
	return nil
}

// Forget deletes acme.sh's record of a certificate, so its cron job no
// longer tries to renew it.
func (a *AcmeSh) Forget(domain string) error {
	if domain == "" || domain != filepath.Base(domain) || strings.HasPrefix(domain, ".") {
		return fmt.Errorf("domeniu invalid")
	}
	return os.RemoveAll(filepath.Join(a.Home, "data", domain+"_ecc"))
}

var (
	stampRe = regexp.MustCompile(`^\[[^\]]*\] `)
	colorRe = regexp.MustCompile("\x1b\\[[0-9;]*m")
	// acme.sh's own hints, useless to somebody who only sees the panel.
	noiseRe = regexp.MustCompile(`(?i)--debug|--force|--log|please (add|check) .*log|how-to-debug|^see: |libcurl-errors|Cannot make POST request to ,|"type":|"status":`)
	errRe   = regexp.MustCompile(`(?i)"detail"|error|invalid|refused|cannot|can not|failed|rate ?limit|too many|timeout|not `)
)

// reason picks the lines that explain a failure from acme.sh's output, short
// enough for the panel's one-shot message (a cookie). The full output goes
// to the log.
func reason(ctx context.Context, out string, err error) string {
	if ctx.Err() == context.DeadlineExceeded {
		return "autoritatea nu a răspuns în 5 minute"
	}
	var hits []string
	last := err.Error()
	for _, l := range strings.Split(colorRe.ReplaceAllString(out, ""), "\n") {
		l = strings.TrimSpace(stampRe.ReplaceAllString(strings.TrimSpace(l), ""))
		if l == "" || noiseRe.MatchString(l) {
			continue
		}
		last = l
		if errRe.MatchString(l) && !slices.Contains(hits, l) {
			hits = append(hits, l)
		}
	}
	if len(hits) == 0 {
		return last
	}
	if len(hits) > 3 {
		hits = hits[len(hits)-3:]
	}
	r := []rune(strings.Join(hits, "; "))
	if len(r) > 350 {
		r = append(r[:350], '…')
	}
	return string(r)
}

// Info describes an installed certificate.
type Info struct {
	Hosts     []string
	Issuer    string
	CA        string // LetsEncrypt, ZeroSSL or "" for any other
	NotBefore time.Time
	NotAfter  time.Time
}

// Read parses the first certificate of a PEM file.
func Read(certFile string) (*Info, error) {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: nu e un certificat PEM", certFile)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	i := &Info{Hosts: c.DNSNames, Issuer: c.Issuer.CommonName, NotBefore: c.NotBefore, NotAfter: c.NotAfter}
	if len(c.Issuer.Organization) > 0 {
		i.Issuer = c.Issuer.Organization[0]
	}
	switch l := strings.ToLower(i.Issuer); {
	case strings.Contains(l, "let's encrypt"):
		i.CA = LetsEncrypt
	case strings.Contains(l, "zerossl"):
		i.CA = ZeroSSL
	}
	return i, nil
}

// Due reports whether less than a third of the certificate's life is left.
// acme.sh's own cron job renews earlier than that, so a due certificate
// means that job did not manage. A share of the lifetime, not a number of
// days, because authorities keep shortening it (90 days, then 64 and 45).
func (i *Info) Due(now time.Time) bool {
	return i.NotAfter.Sub(now) < i.NotAfter.Sub(i.NotBefore)/3
}

// Days left, never negative.
func (i *Info) Days(now time.Time) int { return max(0, int(i.NotAfter.Sub(now).Hours()/24)) }

// Covers reports whether the certificate is valid for a host name.
func (i *Info) Covers(host string) bool {
	for _, h := range i.Hosts {
		if h == host {
			return true
		}
		if base, ok := strings.CutPrefix(h, "*."); ok {
			if _, rest, _ := strings.Cut(host, "."); rest == base {
				return true
			}
		}
	}
	return false
}
