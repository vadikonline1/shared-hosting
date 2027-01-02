package cms

import (
	"context"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// WPCLIURL is WP-CLI's own address for its newest stable version; its
// checksum is at the same address with .sha512.
const WPCLIURL = "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"

// WPCLI keeps a copy of wp-cli.phar. Only sites run it.
type WPCLI struct {
	URL, Dir  string
	Directory string // instead of DirectoryURL (tests)
	mu        sync.Mutex
}

const wpCLIAge = 7 * 24 * time.Hour

// Helper is the PHP that the panel runs through WP-CLI inside a site: it
// lists what WordPress has and changes settings and users. What it is asked
// comes in a file, so that no password is on a command line.
//
//go:embed helper.php
var Helper string

// Direct runs Helper without WP-CLI.
//
//go:embed direct.php
var Direct string

// Fetch returns the path of wp-cli.phar, downloaded again once a week. The
// old copy is good enough when that fails.
func (c *WPCLI) Fetch(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := filepath.Join(c.Dir, "wp-cli.phar")
	fi, serr := os.Stat(p)
	if serr == nil && time.Since(fi.ModTime()) < wpCLIAge {
		return p, nil
	}
	if err := c.download(ctx, p); err != nil {
		if serr == nil {
			return p, nil
		}
		return "", fmt.Errorf("descărcarea WP-CLI: %w", err)
	}
	return p, nil
}

func (c *WPCLI) download(ctx context.Context, p string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	w := &WordPress{}
	sum, err := w.get(ctx, c.URL+".sha512", 1024)
	if err != nil {
		return err
	}
	b, err := w.get(ctx, c.URL, 32<<20)
	if err != nil {
		return err
	}
	h := sha512.Sum512(b)
	if f := strings.Fields(string(sum)); len(f) == 0 || f[0] != hex.EncodeToString(h[:]) {
		return errors.New("suma de control nu se potrivește")
	}
	if err := os.MkdirAll(c.Dir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(p+".new", b, 0o640); err != nil {
		return err
	}
	return os.Rename(p+".new", p)
}
