// Package gitsync fetches a site's code from a Git repository (a branch or
// the newest release tag) with the git command line, as the panel user.
// A token for private repositories goes through the child's environment
// (an HTTP header), never through argv, the URL or a file.
package gitsync

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Repo is what to fetch.
type Repo struct {
	URL    string
	Mode   string // "branch" or "release" (newest version tag)
	Branch string
	Token  string
	// Variant picks one archive or tag series of a release; empty is the
	// source code of the newest v1.2.3 tag.
	Variant string
}

var (
	branchRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)
	shaRe    = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// AllowFile lets tests use file:// repositories.
var AllowFile = false

// Validate checks the repository settings.
func (r *Repo) Validate() error {
	r.URL = strings.TrimSpace(r.URL)
	u, err := url.Parse(r.URL)
	ok := err == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.Scheme == "https"
	if AllowFile && err == nil && u.Scheme == "file" {
		ok = true
	}
	if !ok || strings.ContainsAny(r.URL, " \n\t'\"\\") {
		return errors.New("adresa repository-ului trebuie să fie https://gazda/cale (fără utilizator sau parolă în URL)")
	}
	switch r.Mode {
	case "branch":
		r.Branch = strings.TrimSpace(r.Branch)
		if !branchRe.MatchString(r.Branch) || strings.HasPrefix(r.Branch, "-") || strings.Contains(r.Branch, "..") {
			return errors.New("nume de branch invalid")
		}
	case "release":
		r.Variant = strings.TrimSpace(r.Variant)
		if !variantRe.MatchString(r.Variant) {
			return errors.New("variantă de release invalidă: litere, cifre și . _ - + @ /")
		}
	default:
		return errors.New("alege branch sau release")
	}
	if strings.ContainsAny(r.Token, "\n\r") || len(r.Token) > 500 {
		return errors.New("token invalid")
	}
	return nil
}

// Git runs git commands. Bin can be replaced in tests.
type Git struct {
	Bin  string            // "git"
	Home string            // HOME for git (no user config is read)
	HTTP http.RoundTripper // for release archives; nil is the default
}

func (g *Git) cmd(ctx context.Context, dir string, r *Repo, args ...string) *exec.Cmd {
	bin := g.Bin
	if bin == "" {
		bin = "git"
	}
	c := exec.CommandContext(ctx, bin, args...)
	c.Dir = dir
	proto := "https"
	if AllowFile {
		proto = "https:file"
	}
	c.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + g.Home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_ALLOW_PROTOCOL=" + proto, "GIT_ASKPASS=/bin/false", "SSH_ASKPASS=/bin/false",
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "GIT_SSL_CAINFO"} {
		if v, ok := os.LookupEnv(k); ok {
			c.Env = append(c.Env, k+"="+v)
		}
	}
	if r != nil && r.Token != "" {
		// Works with GitHub, GitLab, Gitea and Bitbucket access tokens.
		auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + r.Token))
		c.Env = append(c.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+auth)
	}
	return c
}

func (g *Git) run(ctx context.Context, dir string, r *Repo, args ...string) ([]byte, error) {
	c := g.cmd(ctx, dir, r, args...)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if r != nil && r.Token != "" {
			msg = strings.ReplaceAll(msg, r.Token, "***")
		}
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return out, fmt.Errorf("git %s: %s", args[0], msg)
	}
	return out, nil
}

// Remote finds the ref to deploy and its commit: the branch head, or the
// newest version tag (v1.2.3 / 1.2) for "release".
func (g *Git) Remote(ctx context.Context, r *Repo) (ref, sha string, err error) {
	if r.Mode == "branch" {
		out, err := g.run(ctx, "", r, "ls-remote", "--heads", "--", r.URL, "refs/heads/"+r.Branch)
		if err != nil {
			return "", "", err
		}
		f := strings.Fields(string(out))
		if len(f) < 2 || !shaRe.MatchString(f[0]) {
			return "", "", fmt.Errorf("branch-ul %s nu există", r.Branch)
		}
		return "refs/heads/" + r.Branch, f[0], nil
	}
	tags, err := g.tags(ctx, r)
	if err != nil {
		return "", "", err
	}
	t, err := pickTag(tags, "")
	if err != nil {
		return "", "", err
	}
	return "refs/tags/" + t.name, t.sha, nil
}

// Archive fetches ref (shallow) into workDir and writes its tree as a tar
// file to dst. Returns the commit.
func (g *Git) Archive(ctx context.Context, r *Repo, ref, workDir, dst string) (string, error) {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(workDir, "HEAD")); err != nil {
		if _, err := g.run(ctx, workDir, nil, "init", "-q", "--bare"); err != nil {
			return "", err
		}
	}
	if _, err := g.run(ctx, workDir, r, "fetch", "-q", "--depth", "1", "--no-tags", "--", r.URL, "+"+ref+":refs/hpanel/deploy"); err != nil {
		return "", err
	}
	out, err := g.run(ctx, workDir, nil, "rev-parse", "refs/hpanel/deploy^{commit}")
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(out))
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	c := g.cmd(ctx, workDir, nil, "archive", "--format=tar", sha)
	c.Stdout = f
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("git archive: %s", strings.TrimSpace(stderr.String()))
	}
	// Keep the cache small.
	_, _ = g.run(ctx, workDir, nil, "gc", "-q", "--prune=now")
	return sha, nil
}
