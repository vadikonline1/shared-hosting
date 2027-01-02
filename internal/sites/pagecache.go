package sites

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gate"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/pagecache"
	"github.com/vadikonline1/shared-hosting/internal/phpext"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// SettingPageCacheWP is "off" when new WordPress sites start without the
// page cache.
const SettingPageCacheWP = "page_cache_wp"

const (
	// A site's kept pages may not fill the disk: over the limit all go.
	cacheMaxBytes = 256 << 20
	cacheMaxPages = 20000
	// cacheAppAge: pages of an application that manages the cache itself
	// (such as the LiteSpeed Cache plugin) may be meant to stay a week.
	cacheAppAge = 8 * 24 * time.Hour
	// cacheFlag, in the site's tmp/, is left by PHP when it could no longer
	// tell the web server that the site changed.
	cacheFlag = ".hpanel-cache-purge"
	// cacheSettle is enough for the web server to load a new configuration.
	cacheSettle = 5 * time.Second
)

// PageCacheReady reports whether this server has the page cache.
func (m *Manager) PageCacheReady() bool { return m.PageCacheDir != "" && m.PHPIniDir != "" }

// cacheStore is a site's directory of kept pages. With the cache off another
// one is used, so pages kept before are never shown again.
func (m *Manager) cacheStore(s *store.Site, on bool) string {
	if m.PageCacheDir == "" || s.Kind != "php" {
		return ""
	}
	name := s.Slug
	if !on {
		name += "-app"
	}
	return filepath.Join(m.PageCacheDir, name)
}

// writeCache writes the PHP side of a site's page cache next to its
// extensions and returns the vhost's part, with a hash of the PHP file.
func (m *Manager) writeCache(s *store.Site, php phpext.Dir) (ols.Cache, string) {
	c := pagecache.Parse(s.PageCache)
	out := ols.Cache{Store: m.cacheStore(s, false)}
	if out.Store == "" || php.Path == "" {
		return out, ""
	}
	dir := filepath.Join(filepath.Dir(php.Path), "web")
	file := filepath.Join(dir, "cache.php")
	if !c.On {
		return out, "" // the file stays: the web server still uses it until it reloads
	}
	_, def := m.phpDefaults()
	own := iniOf(s.PHPIni)
	chain, ok := own["auto_prepend_file"]
	if !ok {
		chain = def["auto_prepend_file"]
	}
	text, err := c.Prepend(chain)
	if err == nil {
		err = phpext.WriteWeb(dir, file, text)
	}
	if err != nil {
		log.Printf("cache de pagini %s: %v", s.Domain, err)
		return out, ""
	}
	h := sha256.Sum256([]byte(text))
	return ols.Cache{Store: m.cacheStore(s, true), Rules: c.Rules(), Prepend: file}, hex.EncodeToString(h[:6])
}

// PageCacheView is the page cache of a site, for the panel.
type PageCacheView struct {
	pagecache.Config
	Ready     bool
	WordPress bool // found in the served directory
	Usage     pagecache.Usage
	Default   int // TTL offered first
}

// PageCacheView describes a PHP site's cache.
func (m *Manager) PageCacheView(s *store.Site) PageCacheView {
	v := PageCacheView{Config: pagecache.Parse(s.PageCache), Ready: m.PageCacheReady() && m.phpScanDir(s) != "", WordPress: m.isWordPress(s)}
	v.Default = pagecache.DefaultTTL
	if v.WordPress {
		v.Default = pagecache.DefaultTTLWordPress
	}
	if v.TTL == 0 {
		v.TTL = v.Default
	}
	if v.On {
		v.Usage, _ = pagecache.Size(m.cacheStore(s, true))
	}
	return v
}

func (m *Manager) isWordPress(s *store.Site) bool {
	return s.CMS == "wordpress" || m.wordPressIn(s, s.DocRoot())
}

// wordPressIn reports whether a served directory of a PHP site holds WordPress.
func (m *Manager) wordPressIn(s *store.Site, dir string) bool {
	if s.Kind != "php" {
		return false
	}
	_, err := os.Stat(filepath.Join(m.OLS.SiteRoot(s.Domain), dir, "wp-includes", "version.php"))
	return err == nil
}

// SetPageCache saves a site's page cache settings and starts afresh.
func (m *Manager) SetPageCache(id int64, c pagecache.Config) error {
	s, err := m.phpSite(id)
	if err != nil {
		return err
	}
	if c.On && !m.PageCacheReady() {
		return errors.New("cache-ul de pagini nu e pornit pe acest server: rulează din nou install.sh")
	}
	if c.TTL == 0 {
		c.TTL = pagecache.DefaultTTL
	}
	if err := c.Check(); err != nil {
		return err
	}
	if err := m.Store.SetSitePageCache(id, c.String()); err != nil {
		return err
	}
	s.PageCache = c.String()
	m.forgetPages(s)
	if err := m.Apply(); err != nil {
		return err
	}
	// The web server takes a moment to use the new rules; pages kept until
	// then followed the old ones.
	go func() {
		time.Sleep(cacheSettle)
		if m.forgetPages(s); c.On {
			m.purgeLogged(s)
		}
	}()
	return nil
}

// forgetPages removes a site's kept pages.
func (m *Manager) forgetPages(s *store.Site) {
	if dir := m.cacheStore(s, true); dir != "" {
		if _, err := pagecache.Clean(dir, time.Time{}); err != nil {
			log.Printf("cache de pagini %s: %v", s.Domain, err)
		}
	}
}

func (m *Manager) webAddr(tls bool) string {
	switch {
	case tls && m.WebTLSAddr != "":
		return m.WebTLSAddr
	case tls:
		return "127.0.0.1:443"
	case m.WebAddr != "":
		return m.WebAddr
	}
	return "127.0.0.1:80"
}

// webGet asks this server's web server, whatever DNS says.
func (m *Manager) webGet(ctx context.Context, u string, header http.Header) (*http.Response, []byte, time.Duration, error) {
	c := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // loopback: the certificate is checked elsewhere
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, m.webAddr(strings.HasSuffix(addr, ":443")))
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "hpanel")
	if k := m.GateKey(req.URL.Hostname()); k != "" {
		req.AddCookie(&http.Cookie{Name: gate.Cookie, Value: gate.Value(k, time.Now())})
	}
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp, body, time.Since(start), err
}

// PurgePageCache empties a site's page cache. The order to do so goes
// through the web server itself, which is the only one that also knows the
// pages it holds in memory: it asks the panel for a one-time address, and
// the panel answers with the order (CachePurgeAnswer).
func (m *Manager) PurgePageCache(ctx context.Context, s *store.Site) error {
	if !pagecache.Parse(s.PageCache).On || s.Suspended {
		return nil
	}
	list, err := m.HostStates(s.ID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(h HostState) bool { return !h.Stopped })
	if i < 0 {
		return nil
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	done := make(chan struct{})
	m.purges.Store(token, done)
	defer m.purges.Delete(token)
	var last error
	for i := range 4 {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(i) * time.Second): // the web server may be reloading
			}
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		resp, _, _, err := m.webGet(rctx, "http://"+list[i].Host+pagecache.PurgePath+token, nil)
		cancel()
		select {
		case <-done:
			return nil
		default:
		}
		if last = err; err == nil {
			last = fmt.Errorf("serverul web a răspuns %d", resp.StatusCode)
		}
	}
	return fmt.Errorf("cache-ul nu a putut fi golit: %w", last)
}

// CachePurgeAnswer reports whether a request carries a purge order of this
// panel. Each is good once.
func (m *Manager) CachePurgeAnswer(token string) bool {
	c, ok := m.purges.LoadAndDelete(token)
	if ok {
		close(c.(chan struct{}))
	}
	return ok
}

func (m *Manager) purgeLogged(s *store.Site) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := m.PurgePageCache(ctx, s); err != nil {
		log.Printf("cache de pagini %s: %v", s.Domain, err)
	}
}

// PageCacheLoop empties the caches of the sites that asked for it, keeps
// them small and removes old pages.
func (m *Manager) PageCacheLoop(ctx context.Context) {
	if m.PageCacheDir == "" {
		return
	}
	for n := 0; ; n++ {
		m.pageCacheRound(ctx, n%60 == 0)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

func (m *Manager) pageCacheRound(ctx context.Context, old bool) {
	list, err := m.Store.Sites()
	if err != nil {
		log.Printf("cache de pagini: %v", err)
		return
	}
	for i := range list {
		s := &list[i]
		if s.Kind != "php" {
			continue
		}
		c := pagecache.Parse(s.PageCache)
		dir := m.cacheStore(s, c.On)
		if !c.On && !old {
			continue
		}
		flag := filepath.Join(m.OLS.SiteRoot(s.Domain), "tmp", cacheFlag)
		purge := c.On && os.Remove(flag) == nil
		if u, _ := pagecache.Size(dir); u.Bytes > cacheMaxBytes || u.Pages > cacheMaxPages {
			log.Printf("cache de pagini %s: %d pagini, %d MB: golit", s.Domain, u.Pages, u.Bytes>>20)
			if _, err := pagecache.Clean(dir, time.Time{}); err != nil {
				log.Printf("cache de pagini %s: %v", s.Domain, err)
			}
			purge = c.On
		}
		if purge {
			rctx, cancel := context.WithTimeout(ctx, time.Minute)
			if err := m.PurgePageCache(rctx, s); err != nil {
				log.Printf("cache de pagini %s: %v", s.Domain, err)
			}
			cancel()
		}
		if old {
			age := cacheAppAge
			if c.On {
				age = time.Duration(c.TTL+pagecache.Stale)*time.Second + time.Minute
			}
			if _, err := pagecache.Clean(dir, time.Now().Add(-age)); err != nil {
				log.Printf("cache de pagini %s: %v", s.Domain, err)
			}
		}
	}
}

// Speed is how fast a site's page is made and, with the cache, sent.
type Speed struct {
	Made, Kept time.Duration
	Hit        bool
	Static     bool   // a file: PHP has no part in it
	Why        string // why it is not kept
}

// Times is how many times faster a kept page is.
func (s Speed) Times() int {
	if s.Kept <= 0 {
		return 0
	}
	return int(s.Made / s.Kept)
}

// MeasurePage loads a page of the site without the cache and from it.
func (m *Manager) MeasurePage(ctx context.Context, id int64, path string) (Speed, error) {
	var sp Speed
	s, err := m.phpSite(id)
	if err != nil {
		return sp, err
	}
	path = pagecache.CleanPath(path)
	if path == "" {
		path = "/"
	}
	u := &url.URL{Scheme: "http", Host: s.Domain, Path: path}
	if m.toOLS(*s).SSL {
		u.Scheme = "https"
	}
	h := http.Header{"X-Hpanel-Nocache": {"1"}}
	for i := 0; ; i++ { // the site may prefer www or a language
		resp, _, d, err := m.webGet(ctx, u.String(), h)
		if err != nil {
			return sp, err
		}
		if loc := resp.Header.Get("Location"); resp.StatusCode/100 == 3 && loc != "" {
			next, err := u.Parse(loc)
			if err != nil || i >= 5 || next.Hostname() != s.Domain && next.Hostname() != "www."+s.Domain || next.Scheme == "https" && u.Scheme != "https" {
				return sp, fmt.Errorf("pagina redirecționează spre %s", loc)
			}
			u = next
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return sp, fmt.Errorf("site-ul răspunde cu %d", resp.StatusCode)
		}
		sp.Made = d
		break
	}
	// The first answer may still have started PHP.
	for range 2 {
		if _, _, d, err := m.webGet(ctx, u.String(), h); err == nil && d < sp.Made {
			sp.Made = d
		}
	}
	if !pagecache.Parse(s.PageCache).On {
		return sp, nil
	}
	// PHP names itself in the answer to a check; a file does not.
	h.Set("X-Hpanel-Check", "1")
	resp, _, _, err := m.webGet(ctx, u.String(), h)
	if err != nil {
		return sp, err
	}
	if resp.Header.Get("X-Hpanel-Cache") == "" {
		sp.Static = true
		return sp, nil
	}
	for i := range 6 {
		if i > 1 {
			time.Sleep(400 * time.Millisecond) // pages made in the second of a purge are not kept
		}
		resp, _, d, err := m.webGet(ctx, u.String(), nil)
		if err != nil {
			return sp, err
		}
		if strings.HasPrefix(resp.Header.Get("X-Litespeed-Cache"), "hit") && (!sp.Hit || d < sp.Kept) {
			sp.Hit, sp.Kept = true, d
			if i > 3 {
				break
			}
		}
	}
	if sp.Hit {
		return sp, nil
	}
	resp, _, _, err = m.webGet(ctx, u.String(), http.Header{"X-Hpanel-Check": {"1"}})
	if err != nil {
		return sp, err
	}
	sp.Why = pagecache.Why(resp.Header.Get("X-Hpanel-Cache"))
	if sp.Why == "" {
		sp.Why = "serverul web nu a păstrat-o (încă o încercare peste un minut)"
	}
	return sp, nil
}
