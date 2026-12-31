package laravel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ComposerURL is Composer's own address for its newest stable version; its
// checksum is at the same address with .sha256sum.
const ComposerURL = "https://getcomposer.org/download/latest-stable/composer.phar"

// Composer keeps a copy of composer.phar. Only sites run it.
type Composer struct {
	URL, Dir string
	mu       sync.Mutex
}

const composerAge = 7 * 24 * time.Hour

// Fetch returns the path of composer.phar, downloaded again once a week. The
// old copy is good enough when that fails.
func (c *Composer) Fetch(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := filepath.Join(c.Dir, "composer.phar")
	fi, serr := os.Stat(p)
	if serr == nil && time.Since(fi.ModTime()) < composerAge {
		return p, nil
	}
	if err := c.download(ctx, p); err != nil {
		if serr == nil {
			return p, nil
		}
		return "", fmt.Errorf("descărcarea Composer: %w", err)
	}
	return p, nil
}

func (c *Composer) get(ctx context.Context, u string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

func (c *Composer) download(ctx context.Context, p string) error {
	sum, err := c.get(ctx, c.URL+".sha256sum")
	if err != nil {
		return err
	}
	b, err := c.get(ctx, c.URL)
	if err != nil {
		return err
	}
	h := sha256.Sum256(b)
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
