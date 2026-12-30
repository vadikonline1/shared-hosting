package web

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/ols"
)

// E-mail login links. The link points at a host the panel serves (the
// request's host only when it is the panel or a site's panel alias), never
// at a Host header an attacker chose.

func (s *Server) captchaCSP(w http.ResponseWriter) {
	if c := s.captcha(); c.On() {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' "+c.CSP()+
			"; frame-src "+c.CSP()+"; connect-src 'self' "+c.CSP()+"; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	}
}

func (s *Server) loginEmailPage(w http.ResponseWriter, r *http.Request) {
	s.captchaCSP(w)
	s.render(w, r, "loginemail", "Link pe e-mail", map[string]any{"Captcha": s.captcha(), "Step": "ask"}, "", "")
}

func (s *Server) loginEmail(w http.ResponseWriter, r *http.Request) {
	s.captchaCSP(w)
	data := map[string]any{"Captcha": s.captcha(), "Step": "ask"}
	if c := s.captcha(); c.On() {
		if err := c.Verify(r.Context(), r.FormValue(c.ResponseField()), clientIP(r)); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			s.render(w, r, "loginemail", "Link pe e-mail", data, "", err.Error())
			return
		}
	}
	email := strings.TrimSpace(r.FormValue("email"))
	u, tok, err := s.Auth.RequestLink(clientIP(r), email)
	if err != nil {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "loginemail", "Link pe e-mail", data, "", err.Error())
		return
	}
	if u != nil {
		link := "https://" + s.linkHost(r) + "/login/link?t=" + url.QueryEscape(tok)
		body := fmt.Sprintf("Bună, %s,\n\nApasă linkul de mai jos ca să intri în panel. Linkul e valabil %d minute și merge o singură dată:\n\n%s\n\nCererea a venit de la IP-ul %s. Dacă nu ai cerut-o tu, ignoră acest e-mail.\n",
			u.Name, int(auth.LinkTTL.Minutes()), link, clientIP(r))
		if err := s.Mailer.SendTo(u.Email, "Link de autentificare", body); err != nil {
			log.Printf("link de autentificare pentru %s: %v", u.Name, err)
		}
	}
	data["Step"] = "sent"
	s.render(w, r, "loginemail", "Link pe e-mail", data, "", "")
}

// linkHost is the request's host when the panel serves it, else PanelHost.
func (s *Server) linkHost(r *http.Request) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.ToLower(h)
	if h == s.PanelHost {
		return h
	}
	if list, err := s.Store.Sites(); err == nil {
		for _, st := range list {
			if !st.PanelAlias {
				continue
			}
			for _, ph := range ols.PanelHosts(ols.Site{Domain: st.Domain}) {
				if h == ph {
					return h
				}
			}
		}
	}
	return s.PanelHost
}

// loginLinkPage asks for a click before using the link, so mail scanners
// that open links do not consume it.
func (s *Server) loginLinkPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.render(w, r, "loginemail", "Autentificare", map[string]any{"Step": "confirm", "Token": r.URL.Query().Get("t")}, "", "")
}

func (s *Server) loginLink(w http.ResponseWriter, r *http.Request) {
	token, pending, err := s.Auth.LoginWithLink(clientIP(r), r.FormValue("t"))
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "loginemail", "Autentificare", map[string]any{"Step": "ask", "Captcha": s.captcha()}, "", err.Error())
		return
	}
	if pending != "" {
		http.SetCookie(w, &http.Cookie{
			Name: pendingCookie, Value: pending, Path: "/login", HttpOnly: true,
			Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: 300,
		})
		s.render(w, r, "login2fa", "Cod de verificare", nil, "", "")
		return
	}
	// The link came from the user's mailbox: the address works, and the IP
	// that uses it is as good as confirmed, if they want to keep it.
	if u, _, ok := s.Auth.Session(token); ok && u.Email != "" {
		if err := s.Store.VerifyEmail(u.ID, u.Email); err != nil {
			log.Printf("verificare e-mail %s: %v", u.Name, err)
		}
		if r.FormValue("remember") == "1" {
			if err := s.trustIP(u, clientIP(r), "link"); err != nil {
				log.Printf("IP confirmat prin link pentru %s: %v", u.Name, err)
			}
		}
	}
	s.startSession(w, r, token)
}
