package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"

	"rsc.io/qr"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// --- own account: password and 2FA ---

func (s *Server) accountData(u *store.User, form *channelForm) map[string]any {
	return map[string]any{"U": u, "RecoveryLeft": auth.RecoveryLeft(u.Recovery), "Notify": s.channelsView(u, form)}
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	s.render(w, r, "account", "Contul meu", s.accountData(u, nil), "", "")
}

// totpQR shows the secret being set up, as a QR code for the app.
func (s *Server) totpQR(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	if u.TOTPPending == "" {
		http.NotFound(w, r)
		return
	}
	code, err := qr.Encode(auth.TOTPURI("hpanel "+s.PanelHost, u.Name, u.TOTPPending), qr.M)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	code.Scale = 6
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(code.PNG())
}

func (s *Server) accountOp(w http.ResponseWriter, r *http.Request) {
	u := user(r)
	token, _ := r.Context().Value(tokenKey).(string)
	var err error
	msg := "Salvat"
	switch r.PathValue("op") {
	case "password":
		if !s.Auth.CheckPassword(u, r.FormValue("current")) {
			err = errors.New("parola actuală e greșită")
			break
		}
		var h string
		if h, err = auth.HashPassword(r.FormValue("new")); err == nil {
			err, msg = s.Store.SetPassword(u.ID, h, auth.TokenHash(token)), "Parola a fost schimbată; celelalte sesiuni au fost închise"
		}
	case "totp-start":
		err, msg = s.Store.SetTOTPPending(u.ID, auth.NewTOTPSecret()), "Scanează codul QR cu aplicația, apoi confirmă cu un cod"
	case "totp-confirm":
		if u.TOTPPending == "" {
			err = errors.New("pornește mai întâi configurarea")
			break
		}
		step, ok := auth.CheckTOTP(u.TOTPPending, r.FormValue("code"), timeNow(), 0)
		if !ok {
			err = auth.ErrBadCode
			break
		}
		codes, stored := auth.NewRecoveryCodes()
		if err = s.Store.EnableTOTP(u.ID, step, stored); err != nil {
			break
		}
		// Shown once, on this response only.
		u, _ = s.Store.User(u.ID)
		data := s.accountData(u, nil)
		data["RecoveryCodes"] = codes
		s.render(w, r, "account", "Contul meu", data, "Autentificarea în doi pași e activă. Păstrează codurile de rezervă într-un loc sigur.", "")
		return
	case "totp-disable":
		if !s.Auth.CheckPassword(u, r.FormValue("current")) {
			err = errors.New("parola actuală e greșită")
			break
		}
		err, msg = s.Store.DisableTOTP(u.ID), "Autentificarea în doi pași a fost dezactivată"
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, "/account", err, msg)
}

// --- users (admins only) ---

var userNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

type userView struct {
	store.User
	Sites map[int64]bool
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.Users()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var views []userView
	for _, u := range users {
		v := userView{User: u, Sites: map[int64]bool{}}
		ids, _ := s.Store.UserSites(u.ID)
		for _, id := range ids {
			v.Sites[id] = true
		}
		views = append(views, v)
	}
	sites, _ := s.Store.Sites()
	audit, _ := s.Store.Audit(200)
	s.render(w, r, "users", "Utilizatori", map[string]any{
		"Users": views, "Sites": sites, "Audit": audit, "Me": user(r).ID,
	}, "", "")
}

func siteIDs(r *http.Request) []int64 {
	_ = r.ParseForm()
	var ids []int64
	for _, v := range r.Form["sites"] {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Server) userAdd(w http.ResponseWriter, r *http.Request) {
	name, role := r.FormValue("username"), r.FormValue("role")
	err := func() error {
		if !userNameRe.MatchString(name) {
			return errors.New("nume de utilizator invalid: 2-32 de caractere, litere mici, cifre, . _ -")
		}
		if role != store.RoleAdmin && role != store.RoleClient {
			return errors.New("rol invalid")
		}
		h, err := auth.HashPassword(r.FormValue("password"))
		if err != nil {
			return err
		}
		email, err := normEmail(r.FormValue("email"))
		if err != nil {
			return err
		}
		id, err := s.Store.CreateUser(name, h, role)
		if err != nil {
			return err
		}
		if email != "" {
			if err := s.Store.SetEmail(id, email); err != nil {
				return err
			}
		}
		if role == store.RoleClient {
			return s.Store.SetUserSites(id, siteIDs(r))
		}
		return nil
	}()
	back(w, r, "/users", err, "Utilizator creat: "+name)
}

func (s *Server) userOp(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "uid")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	target, err := s.Store.User(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	msg := "Salvat"
	switch r.PathValue("op") {
	case "password":
		var h string
		if h, err = auth.HashPassword(r.FormValue("password")); err == nil {
			err, msg = s.Store.SetPassword(id, h, ""), "Parola lui "+target.Name+" a fost schimbată"
		}
	case "email":
		var email string
		if email, err = normEmail(r.FormValue("email")); err == nil {
			err, msg = s.Store.SetEmail(id, email), "E-mailul lui "+target.Name+" a fost salvat"
		}
	case "sites":
		err, msg = s.Store.SetUserSites(id, siteIDs(r)), "Site-urile lui "+target.Name+" au fost actualizate"
	case "reset2fa":
		err, msg = s.Store.DisableTOTP(id), "2FA dezactivat pentru "+target.Name
	case "delete":
		switch {
		case id == user(r).ID:
			err = errors.New("nu îți poți șterge propriul cont")
		case target.IsAdmin() && s.Store.AdminCount() <= 1:
			err = errors.New("trebuie să rămână cel puțin un administrator")
		default:
			err, msg = s.Store.DeleteUser(id), fmt.Sprintf("Utilizatorul %s a fost șters", target.Name)
			if err == nil && s.FirewallRules != "" {
				err = s.syncFirewall() // the deleted user's confirmed addresses
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, "/users", err, msg)
}

// normEmail checks a login e-mail ("" = none).
func normEmail(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != v || len(v) > 200 || strings.ContainsAny(v, "\r\n<>") {
		return "", errors.New("adresă de e-mail invalidă")
	}
	return strings.ToLower(v), nil
}
