// Package ssl issues Let's Encrypt certificates with acme.sh, which the
// installer places in the panel user's data directory. acme.sh runs as the
// panel user, both here and from that user's own crontab for renewals.
package ssl

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Issuer interface {
	Issue(ctx context.Context, domains []string, certFile, keyFile string, opt Options) error
}

// Options selects the challenge. With a Cloudflare token the DNS-01
// challenge is used (works behind the orange cloud and for wildcards);
// otherwise HTTP-01 through the shared challenge directory.
type Options struct {
	CloudflareToken string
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
	cmd := exec.CommandContext(ctx, a.bin(), append(base, args...)...)
	cmd.Env = append(append(os.Environ(), "LE_WORKING_DIR="+a.Home), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Issue gets one certificate for all domains (HTTP-01 through the shared
// challenge directory) and installs it at certFile/keyFile.
func (a *AcmeSh) Issue(ctx context.Context, domains []string, certFile, keyFile string, opt Options) error {
	if len(domains) == 0 {
		return fmt.Errorf("niciun domeniu")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	args := []string{"--issue", "--server", "letsencrypt", "--keylength", "ec-256"}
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
		return fmt.Errorf("acme.sh issue: %v\n%s", err, tail(out))
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	out, err := a.run(ctx, nil, "--install-cert", "-d", domains[0], "--ecc",
		"--fullchain-file", certFile, "--key-file", keyFile, "--reloadcmd", a.ReloadCmd)
	if err != nil {
		return fmt.Errorf("acme.sh install-cert: %v\n%s", err, tail(out))
	}
	return nil
}

func tail(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	return strings.Join(lines, "\n")
}
