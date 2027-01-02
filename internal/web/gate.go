package web

import (
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gate"
)

// The answers for visitors of a guarded site (package gate). They come
// through the site's own address, without a panel session.

// gatePage answers every request without the cookie.
func (s *Server) gatePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'")
	w.Header().Set("Retry-After", "3600") // search engines come back later
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, gate.Page)
}

func (s *Server) gateQuestion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	key := s.Sites.GateKey(r.Host)
	if key == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, gate.Question(key, r.Host, time.Now()))
}

func (s *Server) gateAnswer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	now, key := time.Now(), s.Sites.GateKey(r.Host)
	if key == "" {
		http.NotFound(w, r)
		return
	}
	if !gate.Check(key, r.Host, r.PostFormValue("q"), r.PostFormValue("a"), now) {
		http.Error(w, "răspuns greșit", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: gate.Cookie, Value: gate.Value(key, now), Path: "/", MaxAge: 86400, HttpOnly: true,
		Secure: r.Header.Get("X-Forwarded-Proto") == "https", SameSite: http.SameSiteLaxMode})
	fmt.Fprintln(w, "ok")
}
