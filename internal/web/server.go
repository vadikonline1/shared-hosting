// Package web is the panel's HTTP interface. It listens on loopback only;
// OpenLiteSpeed terminates TLS on :443 and proxies to it.
package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

//go:embed templates/*.html
var tplFS embed.FS

//go:embed static/*
var staticFS embed.FS

type Server struct {
	Auth      *auth.Auth
	Sites     *sites.Manager
	Store     *store.Store
	PanelHost string
	PHP       string
	// Secure marks the session cookie Secure. True in production (OLS
	// serves HTTPS); tests turn it off.
	Secure bool
	// SFTPListen is shown on site pages (e.g. ":2222").
	SFTPListen string

	pages map[string]*template.Template
}

type ctxKey int

const csrfKey ctxKey = 0

var funcs = template.FuncMap{
	"size": func(n int64) string {
		switch {
		case n >= 1<<30:
			return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
		case n >= 1<<20:
			return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
		case n >= 1<<10:
			return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
		}
		return fmt.Sprintf("%d B", n)
	},
	"mode": func(m fs.FileMode) string { return fmt.Sprintf("%04o", uint32(m.Perm())) },
	"time": func(t time.Time) string { return t.Format("2006-01-02 15:04") },
	"list": func(v ...string) []string { return v },
	"parent": func(p string) string {
		if i := strings.LastIndex(p, "/"); i > 0 {
			return p[:i]
		}
		return "."
	},
}

func (s *Server) Handler() (http.Handler, error) {
	s.pages = map[string]*template.Template{}
	for _, p := range []string{"login", "dashboard", "site", "files", "edit", "logs", "settings", "backups", "sitebackups"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(tplFS, "templates/layout.html", "templates/"+p+".html")
		if err != nil {
			return nil, err
		}
		s.pages[p] = t
	}

	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)

	authed := http.NewServeMux()
	authed.HandleFunc("POST /logout", s.logout)
	authed.HandleFunc("GET /{$}", s.dashboard)
	authed.HandleFunc("POST /sites", s.createSite)
	authed.HandleFunc("POST /panel/ssl", s.panelSSL)
	authed.HandleFunc("GET /sites/{id}", s.site)
	authed.HandleFunc("POST /sites/{id}/delete", s.deleteSite)
	authed.HandleFunc("POST /sites/{id}/ssl", s.siteSSL)
	authed.HandleFunc("POST /sites/{id}/db", s.createDB)
	authed.HandleFunc("POST /sites/{id}/db/{db}/delete", s.deleteDB)
	authed.HandleFunc("POST /sites/{id}/app", s.appUpdate)
	authed.HandleFunc("POST /sites/{id}/app/{action}", s.appAction)
	authed.HandleFunc("POST /sites/{id}/dns", s.siteDNS)
	authed.HandleFunc("GET /sites/{id}/logs", s.logs)
	authed.HandleFunc("POST /sites/{id}/cron", s.cronAdd)
	authed.HandleFunc("POST /sites/{id}/cron/{job}/{op}", s.cronOp)
	authed.HandleFunc("POST /sites/{id}/sftp", s.sftpAdd)
	authed.HandleFunc("POST /sites/{id}/sftp/{user}/{op}", s.sftpOp)
	authed.HandleFunc("POST /sites/{id}/mail/{op}", s.mailOp)
	authed.HandleFunc("POST /sites/{id}/mail/{kind}/{item}/{op}", s.mailItemOp)
	authed.HandleFunc("GET /sites/{id}/backups", s.siteBackups)
	authed.HandleFunc("POST /sites/{id}/backups/{op}", s.siteBackupOp)
	authed.HandleFunc("GET /backups", s.backupsPage)
	authed.HandleFunc("POST /backups/targets", s.backupTargetAdd)
	authed.HandleFunc("POST /backups/targets/{id}/{op}", s.backupTargetOp)
	authed.HandleFunc("POST /backups/schedule", s.backupSchedule)
	authed.HandleFunc("GET /settings", s.settingsPage)
	authed.HandleFunc("POST /settings", s.saveSettings)
	authed.HandleFunc("GET /sites/{id}/files", s.files)
	authed.HandleFunc("GET /sites/{id}/files/edit", s.editFile)
	authed.HandleFunc("GET /sites/{id}/files/download", s.download)
	authed.HandleFunc("POST /sites/{id}/files/{op}", s.fileOp)
	mux.Handle("/", s.requireAuth(authed))

	return securityHeaders(mux), nil
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie(auth.CookieName)
		var token string
		if c != nil {
			token = c.Value
		}
		csrf, ok := s.Auth.Session(token)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			// Uploads are multipart; ParseMultipartForm makes FormValue see them.
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				r.Body = http.MaxBytesReader(w, r.Body, 512<<20)
				if err := r.ParseMultipartForm(32 << 20); err != nil {
					http.Error(w, "upload prea mare sau invalid", http.StatusBadRequest)
					return
				}
			}
			if !auth.CSRFValid(csrf, r.FormValue("csrf")) {
				http.Error(w, "token CSRF invalid, reîncarcă pagina", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), csrfKey, csrf)))
	})
}

// clientIP trusts X-Forwarded-For only from the local OLS proxy.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	return host
}

type page struct {
	Title     string
	Apps      bool
	CSRF      string
	PanelHost string
	Flash     string
	Error     string
	Data      any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, data any, flash, errMsg string) {
	csrf, _ := r.Context().Value(csrfKey).(string)
	if c, err := r.Cookie(flashCookie); err == nil {
		http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: "", Path: "/", MaxAge: -1})
		if v, err := url.QueryUnescape(c.Value); err == nil {
			kind, msg, _ := strings.Cut(v, "|")
			if kind == "err" && errMsg == "" {
				errMsg = msg
			} else if kind == "ok" && flash == "" {
				flash = msg
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[name].Execute(w, page{Title: title, Apps: s.Sites != nil && s.Sites.Apps != nil, CSRF: csrf, PanelHost: s.PanelHost, Flash: flash, Error: errMsg, Data: data}); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

const flashCookie = "hpanel_flash"

// back redirects after a POST and carries the outcome in a one-shot cookie,
// so messages can't be injected through a crafted link.
func back(w http.ResponseWriter, r *http.Request, to string, err error, ok string) {
	v := ""
	if err != nil {
		log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
		v = "err|" + err.Error()
	} else if ok != "" {
		v = "ok|" + ok
	}
	if v != "" {
		http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: urlq(v), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func idParam(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(r.PathValue(name), 10, 64)
}

func (s *Server) siteFromPath(w http.ResponseWriter, r *http.Request) (*store.Site, bool) {
	id, err := idParam(r, "id")
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	site, err := s.Store.Site(id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, false
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	return site, true
}
