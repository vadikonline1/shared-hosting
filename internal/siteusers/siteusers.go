// Package siteusers gives every site its own Linux user and its directory
// /home/<domain>, so the PHP and cron of one site cannot read another's
// files.
//
// Creating users needs root, which the panel does not have. The panel
// drops a small JSON request into a spool directory; a fixed systemd unit
// (hpanel-siteusers.path → `hpanel siteusers-apply`, root) validates it
// again and does exactly one of two things: create the user hp_<slug> with
// its directory, or delete them. The user names always start with "hp_"
// and the home is always <Root>/<domain>, so a request can never touch
// another account or path.
package siteusers

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	slugRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,252}$`)
	domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	userRe   = regexp.MustCompile(`^hp_[a-z0-9_]{1,29}$`)
)

// UserName is the Linux user of a site: hp_<slug>, shortened with a hash
// when the slug is long (Linux names have at most 32 characters).
func UserName(slug string) string {
	if len(slug) <= 29 {
		return "hp_" + slug
	}
	h := sha1.Sum([]byte(slug))
	return "hp_" + slug[:20] + "_" + hex.EncodeToString(h[:4])
}

// ValidUser reports whether name is a site user name.
func ValidUser(name string) bool { return userRe.MatchString(name) }

// Request asks root to create or delete a site user.
type Request struct {
	Op     string `json:"op"` // create, delete, access
	Domain string `json:"domain"`
	Slug   string `json:"slug"`
}

// Validate checks a request (both sides).
func (r Request) Validate() error {
	if r.Op != "create" && r.Op != "delete" && r.Op != "access" {
		return fmt.Errorf("operație necunoscută: %q", r.Op)
	}
	if len(r.Domain) > 253 || !domainRe.MatchString(r.Domain) {
		return fmt.Errorf("domeniu invalid: %q", r.Domain)
	}
	if !slugRe.MatchString(r.Slug) {
		return fmt.Errorf("slug invalid: %q", r.Slug)
	}
	return nil
}

// User is the request's Linux user.
func (r Request) User() string { return UserName(r.Slug) }

// Client is the panel side.
type Client struct {
	Spool  string // watched by hpanel-siteusers.path
	Result string // results written by root
	Root   string // where site directories live (/home)
	// Wait bounds how long Create waits for root.
	Wait time.Duration
}

// Submit writes a request into the spool.
func (c *Client) Submit(r Request) error {
	_, err := c.submit(r)
	return err
}

func (c *Client) submit(r Request) (file string, err error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	b, _ := json.Marshal(r)
	name := strconv.FormatInt(time.Now().UnixNano(), 10) + ".json"
	tmp := filepath.Join(filepath.Dir(c.Spool), ".siteusers-"+name)
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return "", err
	}
	file = filepath.Join(c.Spool, name)
	return file, os.Rename(tmp, file)
}

// Create asks for the site's user and directory and waits until root has
// finished: the directory exists a moment before the panel may write in it.
func (c *Client) Create(domain, slug string) error {
	since := time.Now()
	file, err := c.submit(Request{Op: "create", Domain: domain, Slug: slug})
	if err != nil {
		return err
	}
	return c.waitFor(domain, since, file, func(err error) bool {
		res, ok := c.lastResult(domain, since)
		return err == nil && ok && res.Op == "create" && res.Error == ""
	})
}

// Delete asks root to remove the site's directory and user, and waits.
func (c *Client) Delete(domain, slug string) error {
	since := time.Now().Add(-time.Second)
	if err := c.Submit(Request{Op: "delete", Domain: domain, Slug: slug}); err != nil {
		return err
	}
	return c.waitFor(domain, since, "", os.IsNotExist)
}

// Access lets the panel read what the site made private (mode 0600 or 0700,
// as many programs do), and waits. Without it such files are not in backups.
func (c *Client) Access(domain, slug string) error {
	since := time.Now()
	file, err := c.submit(Request{Op: "access", Domain: domain, Slug: slug})
	if err != nil {
		return err
	}
	return c.waitFor(domain, since, file, func(error) bool {
		res, ok := c.lastResult(domain, since)
		return ok && res.Op == "access" && res.Error == ""
	})
}

// waitFor waits for root's answer. The request file, when given, is taken
// back if nobody answers: done later, it would leave the directory of a site
// that the panel does not have, and the site could not be created again.
func (c *Client) waitFor(domain string, since time.Time, file string, done func(error) bool) error {
	wait := c.Wait
	if wait == 0 {
		wait = 60 * time.Second
	}
	dir := filepath.Join(c.Root, domain)
	deadline := time.Now().Add(wait)
	for {
		_, err := os.Stat(dir)
		if done(err) {
			return nil
		}
		if res, ok := c.lastResult(domain, since); ok && res.Error != "" {
			return errors.New(res.Error)
		}
		if time.Now().After(deadline) {
			if file != "" && os.Remove(file) != nil {
				// Being run right now: its answer is on the way.
				file, deadline = "", time.Now().Add(10*time.Second)
				continue
			}
			return fmt.Errorf("serverul nu a pregătit %s la timp (hpanel-siteusers)", dir)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// Result is what root did with one request.
type Result struct {
	Time   time.Time `json:"time"`
	Op     string    `json:"op"`
	Domain string    `json:"domain"`
	User   string    `json:"user"`
	Error  string    `json:"error,omitempty"`
}

func readResults(path string) []Result {
	var out []Result
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func (c *Client) lastResult(domain string, since time.Time) (Result, bool) {
	rs := readResults(c.Result)
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i].Domain == domain && rs[i].Time.After(since) {
			return rs[i], true
		}
	}
	return Result{}, false
}

// within reports whether dir is exactly <root>/<one name>.
func within(root, dir string) bool {
	return filepath.Dir(filepath.Clean(dir)) == filepath.Clean(root) && !strings.HasPrefix(filepath.Base(dir), ".")
}
