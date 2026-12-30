package web

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/vadikonline1/shared-hosting/internal/siteusers"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/term"
)

// terminalRecheck is how often an open terminal checks that it still may be.
var terminalRecheck = 20 * time.Second

// terminalOff says why the terminal can't be used ("" = it can).
func (s *Server) terminalOff(site *store.Site) string {
	switch {
	case s.Sites.SiteUsers == nil:
		return "Terminalul cere câte un utilizator Linux pe site (instalare fără --shared-sites-user)."
	case s.TermSocket == "":
		return "Serviciul de terminal (hpanel-term) nu e instalat."
	}
	if _, err := os.Stat(s.TermSocket); err != nil {
		return "Serviciul de terminal (hpanel-term) nu rulează."
	}
	return ""
}

func (s *Server) terminalPage(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	// xterm.js adds <style> elements for its layout; scripts stay 'self'.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	s.render(w, r, "terminal", site.Domain+" · terminal", map[string]any{
		"Site": site, "User": siteusers.UserName(site.Slug), "Root": s.Sites.OLS.SiteRoot(site.Domain),
		"Off": s.terminalOff(site),
	}, "", "")
}

// terminalWS bridges the browser to a session of the root service.
// Messages from the browser: "d<data>" (keys) or "r<cols>,<rows>".
func (s *Server) terminalWS(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	if off := s.terminalOff(site); off != "" {
		http.Error(w, off, http.StatusServiceUnavailable)
		return
	}
	// Accept checks that Origin is this host (no cross-site WebSocket).
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(1 << 20)
	sess, err := term.Dial(s.TermSocket, term.Request{Domain: site.Domain, Slug: site.Slug, Cols: 80, Rows: 24})
	if err != nil {
		c.Close(websocket.StatusInternalError, trimReason(err.Error()))
		return
	}
	defer sess.Close()
	if u := user(r); u != nil {
		s.Store.AddAudit(u.Name, clientIP(r), "terminal "+site.Domain)
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// An open terminal ends with the access it was opened with (logout, the
	// address no longer confirmed).
	go func() {
		t := time.NewTicker(terminalRecheck)
		defer t.Stop()
		token, _ := r.Context().Value(tokenKey).(string)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if u, _, ok := s.Auth.Session(token); !ok || s.accessOf(r, u, token).Level != accessFull || !u.IsAdmin() && !s.Store.CanAccess(u.ID, site.ID) {
				cancel()
				return
			}
		}
	}()
	go func() {
		defer cancel()
		buf := make([]byte, 32<<10)
		for {
			n, err := sess.Read(buf)
			if n > 0 {
				if werr := c.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				c.Close(websocket.StatusNormalClosure, "shell închis")
				return
			}
		}
	}()
	for {
		_, msg, err := c.Read(ctx)
		if err != nil || len(msg) == 0 {
			return
		}
		switch msg[0] {
		case 'd':
			if _, err := sess.Write(msg[1:]); err != nil {
				return
			}
		case 'r':
			cs, rs, _ := strings.Cut(string(msg[1:]), ",")
			cols, _ := strconv.Atoi(cs)
			rows, _ := strconv.Atoi(rs)
			if cols > 0 && rows > 0 && cols < 1000 && rows < 1000 {
				_ = sess.Resize(uint16(cols), uint16(rows))
			}
		}
	}
}

func trimReason(s string) string {
	if len(s) > 120 {
		return s[:120]
	}
	return s
}
