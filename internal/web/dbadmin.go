package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// DBAdmin serves phpMyAdmin (MariaDB) and pgAdmin (PostgreSQL) under
// /dbadmin/<database id>/. Neither can be reached any other way: the panel
// checks on every request that the logged-in user may use that database, and
// only then passes it on, with the account of that one database. The browser
// never sees the password.
type DBAdmin struct {
	// PMAAddr is phpMyAdmin's loopback address in OLS ("" = not installed);
	// PMASecret proves to it that a request comes from the panel.
	PMAAddr, PMASecret string
	// PGSocket is pgAdmin's Unix socket ("" = not installed). systemd starts
	// pgAdmin at the first connection.
	PGSocket string
	// FullSockets: one per temporary pgAdmin (dbfull.go; empty = off).
	FullSockets []string

	once    sync.Once
	pma, pg *httputil.ReverseProxy

	mu       sync.Mutex
	creds    map[string][2]string // engine:name -> account, prepared since start
	opened   map[string]time.Time // user and database -> last audit entry
	pgActive time.Time            // last request of someone working in pgAdmin

	full fullState
}

const (
	dbAdminPrefix = "/dbadmin/"
	// pgAdmin stops 20 minutes after the last request that shows someone is
	// working (hpanel_pgadmin.py). A forgotten tab keeps polling, so its
	// requests are refused a little earlier: they would start it again.
	pgIdle      = 15 * time.Minute
	auditDBOpen = 30 * time.Minute
)

// Tool is the name of the tool for a database ("" = none installed).
func (a *DBAdmin) Tool(d store.Database) string {
	switch {
	case a == nil:
	case d.IsPostgres() && a.PGSocket != "":
		return "pgAdmin"
	case !d.IsPostgres() && a.PMAAddr != "":
		return "phpMyAdmin"
	}
	return ""
}

// pgPassive: what an open pgAdmin tab asks for by itself.
func pgPassive(p string) bool {
	return strings.HasPrefix(p, "/socket.io") || strings.HasPrefix(p, "/misc/ping") ||
		strings.HasPrefix(p, "/misc/cleanup") || strings.HasPrefix(p, "/misc/heartbeat") ||
		strings.HasPrefix(p, "/dashboard/") // its charts refresh every few seconds
}

type dbTarget struct {
	name, user, pass, prefix, base, path, ip string
	host                                     string // a temporary pgAdmin (fullHost)
}

type dbTargetKey struct{}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.\-]+(:[0-9]+)?$|^\[[0-9A-Fa-f:]+\](:[0-9]+)?$`)

func (a *DBAdmin) init(secure bool) {
	mk := func(host string, tr *http.Transport, set func(*http.Request, dbTarget)) *httputil.ReverseProxy {
		return &httputil.ReverseProxy{
			Transport:     tr,
			FlushInterval: -1,
			Rewrite: func(pr *httputil.ProxyRequest) {
				t := pr.In.Context().Value(dbTargetKey{}).(dbTarget)
				out := pr.Out
				out.URL.Scheme, out.URL.Host = "http", host
				if t.host != "" {
					out.URL.Host = t.host
				}
				out.URL.Path = t.path
				out.URL.RawPath = strings.TrimPrefix(pr.In.URL.EscapedPath(), strings.TrimSuffix(t.prefix, "/"))
				// Headers the tools trust, and the panel's own session.
				for h := range out.Header {
					l := strings.ToLower(h)
					if strings.HasPrefix(l, "x-hpanel-") || strings.HasPrefix(l, "x-forwarded-") || strings.Contains(l, "_") ||
						l == "x-script-name" || l == "x-scheme" || l == "authorization" || l == "cookie" {
						delete(out.Header, h)
					}
				}
				for _, c := range pr.In.Cookies() {
					if !strings.HasPrefix(c.Name, "hpanel_") {
						out.AddCookie(c)
					}
				}
				set(out, t)
			},
			ModifyResponse: func(res *http.Response) error {
				t := res.Request.Context().Value(dbTargetKey{}).(dbTarget)
				for _, h := range []string{"Content-Security-Policy", "X-Content-Security-Policy", "X-Webkit-Csp", "X-Frame-Options",
					"Strict-Transport-Security", "Referrer-Policy", "X-Content-Type-Options", "Server", "X-Powered-By"} {
					res.Header.Del(h)
				}
				// Each database has its own cookies, and none can replace
				// the panel's.
				cookies := res.Cookies()
				res.Header.Del("Set-Cookie")
				for _, c := range cookies {
					if strings.HasPrefix(c.Name, "hpanel_") {
						continue
					}
					c.Path, c.Domain, c.Secure = t.prefix, "", secure
					res.Header.Add("Set-Cookie", c.String())
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if r.Context().Err() == nil {
					log.Printf("dbadmin %s: %v", r.URL.Path, err)
				}
				http.Error(w, "Unealta pentru baze de date nu răspunde. Reîncearcă peste câteva secunde.", http.StatusBadGateway)
			},
		}
	}
	a.pma = mk(a.PMAAddr, &http.Transport{MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second}, func(out *http.Request, t dbTarget) {
		out.Header.Set("X-HPanel-Secret", a.PMASecret)
		out.Header.Set("X-HPanel-DB", t.name)
		out.Header.Set("X-HPanel-User", t.user)
		out.Header.Set("X-HPanel-Pass", t.pass)
		out.Header.Set("X-HPanel-Base", t.base)
	})
	a.pg = mk("pgadmin", &http.Transport{
		MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			var d net.Dialer
			sock := a.PGSocket
			// "full<N>.<lease>": the lease in the name keeps connections of
			// one lease from being reused by the next.
			if rest, ok := strings.CutPrefix(addr, "full"); ok {
				n, _, _ := strings.Cut(rest, ".")
				i, err := strconv.Atoi(n)
				if err != nil || i < 0 || i >= len(a.FullSockets) {
					return nil, errors.New("pgAdmin temporar necunoscut")
				}
				sock = a.FullSockets[i]
			}
			return d.DialContext(ctx, "unix", sock)
		},
	}, func(out *http.Request, t dbTarget) {
		out.Header.Set("X-HPanel-DB", t.name)
		out.Header.Set("X-HPanel-User", t.user)
		out.Header.Set("X-HPanel-Pass", t.pass)
		if pgPassive(t.path) {
			out.Header.Set("X-HPanel-Idle", "1")
		}
		out.Header.Set("X-Script-Name", strings.TrimSuffix(t.prefix, "/"))
		out.Header.Set("X-Forwarded-For", t.ip)
		if secure {
			out.Header.Set("X-Forwarded-Proto", "https")
		}
	})
	a.creds, a.opened = map[string][2]string{}, map[string]time.Time{}
}

// dbAdmin is outside requireAuth: that one reads the whole body of a POST
// (an import can be large) and wants the panel's CSRF token, while both
// tools have their own.
func (s *Server) dbAdmin(w http.ResponseWriter, r *http.Request) {
	a := s.DBAdmin
	if a == nil {
		http.NotFound(w, r)
		return
	}
	token := ""
	if c, err := r.Cookie(auth.CookieName); err == nil {
		token = c.Value
	}
	u, _, ok := s.Auth.Session(token)
	if !ok {
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		http.Error(w, "sesiunea a expirat, autentifică-te din nou în panel", http.StatusUnauthorized)
		return
	}
	if s.accessOf(r, u, token).Level != accessFull {
		s.refuseAccess(w, r)
		return
	}
	num, full := strings.CutSuffix(r.PathValue("db"), "-full")
	id, err := strconv.ParseInt(num, 10, 64)
	if err != nil || strconv.FormatInt(id, 10) != num {
		http.NotFound(w, r)
		return
	}
	// The same answer for a database that is someone else's as for one that
	// does not exist.
	d, err := s.Store.Database(id)
	if err != nil || (!u.IsAdmin() && !s.Store.CanAccess(u.ID, d.SiteID)) || a.Tool(*d) == "" {
		http.NotFound(w, r)
		return
	}
	var lease *fullLease
	if full {
		if !a.Full(*d) {
			http.NotFound(w, r)
			return
		}
		if lease = s.fullLease(d, u.ID, auth.TokenHash(token)); lease == nil {
			if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
				http.Redirect(w, r, fmt.Sprintf("/sites/%d/db/%d/full", d.SiteID, d.ID), http.StatusSeeOther)
				return
			}
			http.Error(w, "accesul complet a expirat, deschide-l din nou din panel", http.StatusForbidden)
			return
		}
	}
	if !hostRe.MatchString(r.Host) {
		http.Error(w, "gazdă invalidă", http.StatusBadRequest)
		return
	}
	ip := clientIP(r)
	if s.Shield != nil && u.IsAdmin() {
		s.Shield.SeenAdmin(u.Name, ip)
	}
	prefix := dbAdminPrefix + r.PathValue("db") + "/"
	scheme, ws := "http", "ws"
	if s.Secure {
		scheme, ws = "https", "wss"
	}
	t := dbTarget{name: d.Name, prefix: prefix, base: scheme + "://" + r.Host + prefix, path: "/" + r.PathValue("path"), ip: ip}

	a.once.Do(func() { a.init(s.Secure) })
	proxy := a.pma
	if lease != nil {
		// Also cuts the terminal's open connection when the time is up.
		ctx, cancel := context.WithDeadline(r.Context(), lease.Until)
		defer cancel()
		r = r.WithContext(ctx)
		proxy, t.host = a.pg, fmt.Sprintf("full%d.%d", lease.Slot, lease.Start.UnixNano())
	} else if d.IsPostgres() {
		proxy = a.pg
		a.mu.Lock()
		if !pgPassive(t.path) {
			a.pgActive = timeNow()
		}
		idle := timeNow().Sub(a.pgActive) > pgIdle
		a.mu.Unlock()
		if idle {
			http.Error(w, "pgAdmin s-a oprit din lipsă de activitate, reîncarcă pagina", http.StatusServiceUnavailable)
			return
		}
	}
	if proxy == a.pma {
		owner := auth.TokenHash(token) + "|" + prefix
		if s.toolParts(w, r, t.path, owner) {
			return
		}
		if hasParts(r) {
			whole, f, err := s.parts.swap(r, owner)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			defer f.Close()
			ctx, cancel := toolImportCtx(r.Context())
			defer cancel()
			r = whole.WithContext(ctx)
		}
	}
	// The panel's button opens "/": that always sets the account right, if
	// something (a password changed in phpMyAdmin) made it unusable.
	opening := r.Method == http.MethodGet && t.path == "/"
	if t.user, t.pass, err = s.dbToolAccount(r.Context(), d, opening); err != nil {
		log.Printf("dbadmin %s: %v", d.Name, err)
		http.Error(w, "Baza de date nu poate fi deschisă: "+err.Error(), http.StatusBadGateway)
		return
	}
	if a.firstOpen(u.Name+"\x00"+d.Name, timeNow()) {
		s.Store.AddAudit(u.Name, ip, a.Tool(*d)+" "+d.Name)
	}

	// The tools need inline scripts. The page may load from and send to its
	// own database's addresses only, not to the rest of the panel.
	own := t.base
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src "+own+"; script-src "+own+" 'unsafe-inline' 'unsafe-eval' blob:; style-src "+own+
		" 'unsafe-inline'; img-src "+own+" data: blob:; font-src "+own+" data:; connect-src "+own+" "+ws+"://"+r.Host+prefix+
		"; worker-src "+own+" blob:; frame-src "+own+" blob:; form-action "+own+"; object-src 'none'; base-uri 'none'; frame-ancestors 'self'")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), dbTargetKey{}, t)))
}

// dbToolAccount prepares the database's tool account once per panel start,
// and again each time the tool is opened (fresh).
func (s *Server) dbToolAccount(ctx context.Context, d *store.Database, fresh bool) (string, string, error) {
	a := s.DBAdmin
	key := fmt.Sprintf("%s:%d:%s", d.Engine, d.ID, d.Name)
	a.mu.Lock()
	c, ok := a.creds[key]
	a.mu.Unlock()
	if ok && !fresh {
		return c[0], c[1], nil
	}
	user, pass, err := s.Sites.DBToolAccess(ctx, d)
	if err != nil {
		return "", "", err
	}
	a.mu.Lock()
	a.creds[key] = [2]string{user, pass}
	a.mu.Unlock()
	return user, pass, nil
}

func (a *DBAdmin) firstOpen(key string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	last, ok := a.opened[key]
	a.opened[key] = now
	if len(a.opened) > 1000 {
		for k, t := range a.opened {
			if now.Sub(t) > auditDBOpen {
				delete(a.opened, k)
			}
		}
	}
	return !ok || now.Sub(last) > auditDBOpen
}

// forget drops the prepared accounts after a deletion: a new database can get
// the same name.
func (a *DBAdmin) forget() {
	if a == nil {
		return
	}
	a.mu.Lock()
	clear(a.creds)
	a.mu.Unlock()
}
