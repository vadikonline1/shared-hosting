package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/uninstall"
)

// The complete removal of the panel. The panel checks who asks (password and
// 2FA); the code itself is made, mailed and checked by root (see package
// uninstall), so the panel alone cannot start it.

const uninstallURL = "/settings/uninstall"

// uninstallWait is how long root may take to answer (sending the mail).
var uninstallWait = 30 * time.Second

func (s *Server) uninstallPage(w http.ResponseWriter, r *http.Request) {
	if !s.Uninstall.Available() {
		http.NotFound(w, r)
		return
	}
	st := s.Uninstall.ReadState()
	sites, _ := s.Store.Sites()
	dbs := 0
	for _, x := range sites {
		l, _ := s.Store.Databases(x.ID)
		dbs += len(l)
	}
	remote := false
	targets, _ := s.Store.BackupTargets()
	for _, t := range targets {
		remote = remote || t.Kind != "local"
	}
	s.render(w, r, "uninstall", "Ștergerea completă a panelului", map[string]any{
		"State": st, "Waiting": st.Waiting(timeNow()), "TOTP": user(r).TOTPSecret != "",
		"Sites": len(sites), "Databases": dbs, "Remote": remote,
	}, "", "")
}

func (s *Server) uninstallOp(w http.ResponseWriter, r *http.Request) {
	if !s.Uninstall.Available() {
		http.NotFound(w, r)
		return
	}
	u, ip := user(r), clientIP(r)
	q := uninstall.Request{ID: strings.ReplaceAll(auth.RandomToken(16), "-", "_"), Op: r.PathValue("op"), User: u.Name, IP: ip}
	var err error
	switch q.Op {
	case uninstall.OpCode:
		if strings.TrimSpace(strings.ToLower(r.FormValue("host"))) != strings.ToLower(s.PanelHost) {
			err = errors.New("scrie exact adresa panelului: " + s.PanelHost)
			break
		}
		q.KeepBackups = r.FormValue("keep_backups") == "1"
		err = s.Auth.Confirm(ip, func() bool {
			return s.Auth.CheckPassword(u, r.FormValue("password")) &&
				(u.TOTPSecret == "" || s.Auth.UseCode(u, r.FormValue("totp")))
		})
	case uninstall.OpConfirm:
		q.Code = strings.Join(strings.Fields(r.FormValue("code")), "")
	default:
		http.NotFound(w, r)
		return
	}
	var st uninstall.State
	if err == nil {
		err = s.Uninstall.Submit(q)
	}
	if err == nil {
		st, err = s.Uninstall.Wait(q.ID, uninstallWait)
	}
	if err != nil {
		back(w, r, uninstallURL, err, "")
		return
	}
	if st.Started {
		// Now, not after a redirect: the panel stops in a few seconds.
		s.render(w, r, "uninstall", "Ștergerea completă a panelului", map[string]any{"State": st}, "", "")
		return
	}
	back(w, r, uninstallURL, nil, "Codul a fost trimis pe "+st.Email)
}
