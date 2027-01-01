// Package cms installs ready-to-use platforms (WordPress) into a PHP site:
// it downloads the release, writes the configuration and runs the web
// installer through the local web server, as the panel user.
package cms

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultWordPressURL is the official "latest" release.
const DefaultWordPressURL = "https://wordpress.org/latest.tar.gz"

// WordPress downloads and installs WordPress.
type WordPress struct {
	URL      string // release tarball; DefaultWordPressURL when empty
	CacheDir string // the downloaded tarball is reused for CacheTTL
	CacheTTL time.Duration
	// Local web server addresses; the installer is reached through them
	// with the site's Host header. Defaults 127.0.0.1:443 and 127.0.0.1:80.
	HTTPSAddr, HTTPAddr string
	Client              *http.Client // downloads; http.DefaultClient when nil
}

func (w *WordPress) url() string {
	if w.URL != "" {
		return w.URL
	}
	return DefaultWordPressURL
}

func (w *WordPress) client() *http.Client {
	if w.Client != nil {
		return w.Client
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

// Fetch returns the path of the release tarball, downloading it when the
// cached copy is missing or older than CacheTTL. When the server publishes
// a .sha1 next to the tarball (wordpress.org does), it is checked.
func (w *WordPress) Fetch(ctx context.Context) (string, error) {
	if err := os.MkdirAll(w.CacheDir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(w.CacheDir, "wordpress-latest.tar.gz")
	ttl := w.CacheTTL
	if ttl == 0 {
		ttl = 12 * time.Hour
	}
	if fi, err := os.Stat(dst); err == nil && time.Since(fi.ModTime()) < ttl {
		return dst, nil
	}
	body, err := w.get(ctx, w.url(), 200<<20)
	if err != nil {
		return "", fmt.Errorf("descărcarea WordPress: %w", err)
	}
	if sum, err := w.get(ctx, w.url()+".sha1", 1024); err == nil {
		want := strings.ToLower(strings.TrimSpace(strings.Fields(string(sum) + " x")[0]))
		got := sha1.Sum(body)
		if regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(want) && hex.EncodeToString(got[:]) != want {
			return "", errors.New("descărcarea WordPress: suma de control nu se potrivește")
		}
	}
	tmp := dst + ".part"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return "", err
	}
	return dst, os.Rename(tmp, dst)
}

func (w *WordPress) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := w.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("fișier prea mare")
	}
	return b, err
}

// DBHost turns the panel's MariaDB DSN into a DB_HOST for PHP:
// "localhost:/run/mysqld/mysqld.sock" for a socket, "host:port" for TCP.
func DBHost(dsn string) string {
	if i := strings.Index(dsn, "@unix("); i >= 0 {
		rest := dsn[i+6:]
		if j := strings.Index(rest, ")"); j > 0 {
			return "localhost:" + rest[:j]
		}
	}
	if i := strings.Index(dsn, "@tcp("); i >= 0 {
		rest := dsn[i+5:]
		if j := strings.Index(rest, ")"); j > 0 {
			return rest[:j]
		}
	}
	return "localhost"
}

func phpString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// Salt is a new secret key for wp-config.php.
func Salt() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~"
	b := make([]byte, 64)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}

// SaltNames are the secrets that sign WordPress's cookies.
var SaltNames = []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"}

// Config renders wp-config.php.
func Config(domain, dbName, dbUser, dbPass, dbHost string) string {
	var b strings.Builder
	b.WriteString("<?php\n// Generat de hpanel.\n")
	def := func(k, v string) { fmt.Fprintf(&b, "define(%s, %s);\n", phpString(k), v) }
	def("DB_NAME", phpString(dbName))
	def("DB_USER", phpString(dbUser))
	def("DB_PASSWORD", phpString(dbPass))
	def("DB_HOST", phpString(dbHost))
	def("DB_CHARSET", "'utf8mb4'")
	def("DB_COLLATE", "''")
	for _, k := range SaltNames {
		def(k, phpString(Salt()))
	}
	b.WriteString("$table_prefix = 'wp_';\n")
	def("WP_DEBUG", "false")
	// Updates and plugins write the files directly (PHP owns them through
	// the sites group); the theme/plugin code editor stays off.
	def("FS_METHOD", "'direct'")
	def("DISALLOW_FILE_EDIT", "true")
	def("WP_AUTO_UPDATE_CORE", "'minor'")
	b.WriteString("if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https') { $_SERVER['HTTPS'] = 'on'; }\n")
	// The address follows the request's scheme, so the site works before
	// and after its certificate is issued (HTTP is then sent to HTTPS).
	b.WriteString("$hp_scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';\n")
	def("WP_HOME", "$hp_scheme . "+phpString("://"+domain))
	def("WP_SITEURL", "WP_HOME")
	b.WriteString("if (!defined('ABSPATH')) { define('ABSPATH', __DIR__ . '/'); }\nrequire_once ABSPATH . 'wp-settings.php';\n")
	return b.String()
}

// Admin is the first WordPress account.
type Admin struct {
	Title, User, Password, Email string
}

var userRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{3,60}$`)

// Validate checks the installer fields.
func (a *Admin) Validate() error {
	a.Title, a.User, a.Email = strings.TrimSpace(a.Title), strings.TrimSpace(a.User), strings.TrimSpace(a.Email)
	if a.Title == "" || len(a.Title) > 120 {
		return errors.New("titlul site-ului e obligatoriu")
	}
	if !userRe.MatchString(a.User) || strings.EqualFold(a.User, "admin") {
		return errors.New("utilizator WordPress invalid (3-60 caractere: litere, cifre, ._@-; nu „admin”)")
	}
	if len(a.Password) < 10 {
		return errors.New("parola WordPress trebuie să aibă cel puțin 10 caractere")
	}
	if at := strings.Index(a.Email, "@"); at < 1 || !strings.Contains(a.Email[at:], ".") || strings.ContainsAny(a.Email, " <>\"") {
		return errors.New("e-mailul administratorului WordPress e invalid")
	}
	return nil
}

// localClient sends every request to addr, whatever the URL's host, so the
// Host header (and TLS SNI) names the site while the connection stays on
// this server. The local certificate may not be issued yet.
func localClient(addr string) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // loopback to our own server
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Install waits until the site serves WordPress's installer (the web
// server reloads its configuration in the background) and completes it.
func (w *WordPress) Install(ctx context.Context, domain string, a Admin, wait time.Duration) error {
	https, plain := w.HTTPSAddr, w.HTTPAddr
	if https == "" {
		https = "127.0.0.1:443"
	}
	if plain == "" {
		plain = "127.0.0.1:80"
	}
	deadline := time.Now().Add(wait)
	var last error
	for {
		for _, ep := range []struct{ scheme, addr string }{{"https", https}, {"http", plain}} {
			c := localClient(ep.addr)
			base := ep.scheme + "://" + domain + "/wp-admin/install.php"
			resp, err := c.Get(base)
			if err != nil {
				last = err
				continue
			}
			page, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusFound && strings.Contains(resp.Header.Get("Location"), "https://") && ep.scheme == "http" {
				last = errors.New("redirecționat la HTTPS")
				continue
			}
			// The first page is either the form or, when WordPress can download
			// translations, its language chooser, which never names install.php.
			ready := bytes.Contains(page, []byte("install.php")) || bytes.Contains(page, []byte(`id="setup"`))
			if resp.StatusCode != http.StatusOK || !ready {
				if bytes.Contains(page, []byte("already installed")) {
					return nil
				}
				last = fmt.Errorf("%s: HTTP %d", base, resp.StatusCode)
				continue
			}
			form := url.Values{
				"weblog_title": {a.Title}, "user_name": {a.User}, "admin_password": {a.Password},
				"admin_password2": {a.Password}, "pw_weak": {"1"}, "admin_email": {a.Email},
				"blog_public": {"1"}, "Submit": {"Install WordPress"}, "language": {""},
			}
			resp, err = c.PostForm(base+"?step=2", form)
			if err != nil {
				return err
			}
			page, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && bytes.Contains(page, []byte("wp-login.php")) && !bytes.Contains(page, []byte(`class="message"`)) {
				return nil
			}
			return fmt.Errorf("instalarea WordPress nu a reușit (HTTP %d)", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("site-ul nu a răspuns la timp: %v", last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}
