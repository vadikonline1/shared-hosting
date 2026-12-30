package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/firewall"
	"github.com/vadikonline1/shared-hosting/internal/health"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
)

// Access only from confirmed addresses. A password (or a stolen session) is
// not enough: from an address the user hasn't confirmed, a logged-in browser
// reaches only this page. There it can confirm the address, with a code or
// link sent by e-mail or an authenticator code, or open the view-only page
// for 30 minutes. The firewall opens SSH and SFTP for confirmed addresses.
//
// It applies to users who have a proven way to confirm (store.CanConfirm):
// asking the others would only lock them out.

const (
	accessURL = "/access"
	viewURL   = "/view"

	// SettingIPConfirm "off" stops asking on the whole server.
	SettingIPConfirm = "ip_confirm"

	viewTTL   = 30 * time.Minute
	stepTTL   = 10 * time.Minute
	codeTries = 5

	// What a code confirms.
	purposeIP     = "ip"     // the address it was asked from
	purposeEnable = "enable" // that the e-mail address works
	purposeStep   = "step"   // who the user is, before opening access to others
)

var errStep = errors.New("Confirmă întâi că ești tu, apoi reia: se deschide accesul pentru altă adresă IP")

type accessLevel int

const (
	accessNone accessLevel = iota
	accessView
	accessFull
)

type access struct {
	Level accessLevel
	Until time.Time // view-only: its end
}

func accessFrom(r *http.Request) access {
	a, _ := r.Context().Value(accessKey).(access)
	return a
}

// allows is a short list on purpose: a page added later is closed until
// someone puts it here.
func (a access) allows(r *http.Request) bool {
	switch p := r.URL.Path; {
	case a.Level == accessFull, p == accessURL, strings.HasPrefix(p, accessURL+"/"), p == "/logout":
		return true
	case p == viewURL:
		return a.Level == accessView
	}
	return false
}

func (s *Server) ipConfirmOn() bool { return s.Store.Setting(SettingIPConfirm) != "off" }

func (s *Server) protected(u *store.User) bool { return u.CanConfirm() && s.ipConfirmOn() }

// accessOf decides what a session may do from the address of this request.
func (s *Server) accessOf(r *http.Request, u *store.User, token string) access {
	full := access{Level: accessFull}
	on := s.protected(u)
	p, ok := store.IPPrefix(clientIP(r))
	if !ok {
		if on {
			return access{}
		}
		return full
	}
	list, err := s.Store.TrustedIPs(u.ID)
	if err != nil {
		log.Printf("IP-uri confirmate: %v", err)
		if on {
			return access{}
		}
		return full
	}
	for _, t := range list {
		if c, err := netip.ParsePrefix(t.CIDR); err == nil && c.Contains(p.Addr()) {
			if now := timeNow(); now.Sub(t.LastSeen) > 10*time.Minute {
				s.Store.TouchTrustedIP(t.ID, now)
			}
			return full
		}
	}
	// The first address a user connects from needs no confirmation.
	if !u.IPSeeded {
		did, err := s.Store.SeedTrustedIP(u.ID, p.String())
		if err != nil {
			log.Printf("primul IP al lui %s: %v", u.Name, err)
		}
		if did {
			s.trustedChanged()
			return full
		}
	}
	if !on {
		return full
	}
	if t := s.Store.ViewUntil(auth.TokenHash(token), p.String(), timeNow()); !t.IsZero() {
		return access{Level: accessView, Until: t}
	}
	return access{}
}

func (s *Server) refuseAccess(w http.ResponseWriter, r *http.Request) {
	const msg = "adresa IP de pe care ești conectat nu e confirmată"
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	switch {
	case r.Method != http.MethodGet:
		back(w, r, accessURL, errors.New("Nimic nu a fost schimbat: "+msg), "")
	default:
		http.Redirect(w, r, accessURL, http.StatusSeeOther)
	}
}

// trustedChanged applies the confirmed addresses in the firewall.
func (s *Server) trustedChanged() {
	if s.FirewallRules == "" {
		return
	}
	if err := s.syncFirewall(); err != nil {
		log.Printf("firewall: %v", err)
	}
}

func (s *Server) trustIP(u *store.User, ip, via string) error {
	p, ok := store.IPPrefix(ip)
	if !ok {
		return errors.New("adresa IP nu poate fi citită")
	}
	if err := s.Store.AddTrustedIP(u.ID, p.String(), "", via); err != nil {
		return err
	}
	s.Store.AddAudit(u.Name, ip, "IP confirmat: "+p.String())
	s.trustedChanged()
	return nil
}

// TrustPrefix reads an address or a small network to confirm by hand.
func TrustPrefix(v string) (string, error) {
	if p, ok := store.IPPrefix(v); ok {
		return p.String(), nil
	}
	n, err := firewall.NormalizeSource(v)
	if err != nil {
		return "", err
	}
	p, err := netip.ParsePrefix(n)
	if err != nil || p.IsSingleIP() {
		return "", errors.New("scrie o adresă IP")
	}
	if p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 48 {
		return "", errors.New("rețeaua e prea mare: cel mult /16 pentru IPv4 sau /48 pentru IPv6")
	}
	return n, nil
}

func (s *Server) elevated(r *http.Request) time.Time {
	token, _ := r.Context().Value(tokenKey).(string)
	if t := s.Store.ElevatedUntil(auth.TokenHash(token)); t.After(timeNow()) {
		return t
	}
	return time.Time{}
}

// stepNeeded: before access is opened to another address the user confirms
// again who they are, so a browser left open can't do it.
func (s *Server) stepNeeded(r *http.Request) bool {
	return s.protected(user(r)) && s.elevated(r).IsZero()
}

// maskEmail and maskIP: who only has the password learns nothing new, and
// the e-mail tells nothing to who reads it along the way.
func maskEmail(v string) string {
	local, domain, ok := strings.Cut(v, "@")
	if !ok || local == "" {
		return "•••"
	}
	name, tld := domain, ""
	if i := strings.LastIndexByte(domain, '.'); i > 0 {
		name, tld = domain[:i], domain[i:]
	}
	first := func(t string) string {
		for _, c := range t {
			return string(c)
		}
		return ""
	}
	return first(local) + "•••@" + first(name) + "•••" + tld
}

func maskIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "•••"
	}
	if a = a.Unmap(); a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.•••.•••", b[0], b[1])
	}
	b := a.As16()
	return fmt.Sprintf("%x:%x:•••", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]))
}

func codeHash(sess, code string) string {
	h := sha256.Sum256([]byte(sess + "\x00" + code))
	return hex.EncodeToString(h[:])
}

var purposeText = map[string]string{
	purposeIP:     "confirmarea adresei IP",
	purposeEnable: "verificarea adresei de e-mail",
	purposeStep:   "deschiderea accesului pentru altă adresă IP",
}

// sendAccessCode mails a code and a link. Both work only in the browser
// session that asked: who clicks a link they didn't ask for confirms nothing.
func (s *Server) sendAccessCode(r *http.Request, u *store.User, sess, purpose, email string) error {
	if s.Mailer == nil || s.Mailer.Addr == "" {
		return errors.New("serverul de e-mail nu e instalat; folosește codul din aplicația de autentificare")
	}
	ip := clientIP(r)
	p, ok := store.IPPrefix(ip)
	if !ok {
		return errors.New("adresa IP nu poate fi citită")
	}
	if !s.Auth.AllowAccessCode(u.ID, p.String()) {
		return auth.ErrRateLimited
	}
	code, link := auth.RandomDigits(8), auth.RandomToken(32)
	if err := s.Store.SaveAccessCode(store.AccessCode{Sess: sess, UserID: u.ID, Purpose: purpose, IP: p.String(), Email: email,
		CodeHash: codeHash(sess, code), LinkHash: auth.TokenHash(link), Expires: timeNow().Add(codeTTL)}); err != nil {
		return err
	}
	body := fmt.Sprintf("Codul pentru %s:\n\n%s\n\nSau deschide linkul în același browser în care ești conectat:\n\nhttps://%s%s/link?t=%s\n\n"+
		"Sunt valabile %d minute, o singură dată. Cererea a venit de la IP-ul %s.\n\n"+
		"Dacă nu tu ai cerut codul, nu-l da nimănui și schimbă-ți parola: altcineva a intrat cu ea.\n",
		purposeText[purpose], code, s.linkHost(r), accessURL, url.QueryEscape(link), int(codeTTL.Minutes()), maskIP(ip))
	if err := s.Mailer.SendTo(email, "Cod de confirmare", body); err != nil {
		log.Printf("cod de confirmare pentru %s: %v", u.Name, err)
		return errors.New("e-mailul nu a putut fi trimis")
	}
	return nil
}

// confirmed does what the code was asked for.
func (s *Server) confirmed(u *store.User, sess, ip, purpose, email, via string) (string, error) {
	msg := "Confirmat. Ai 10 minute să deschizi accesul pentru alte adrese"
	switch purpose {
	case purposeEnable:
		if err := s.Store.VerifyEmail(u.ID, email); err != nil {
			return "", err
		}
		msg = "Confirmarea adreselor IP e pornită pentru contul tău"
		fallthrough
	case purposeIP:
		if err := s.trustIP(u, ip, via); err != nil {
			return "", err
		}
		if purpose == purposeIP {
			msg = "Adresa IP a fost confirmată"
		}
	case purposeStep:
	default:
		return "", errors.New("confirmare necunoscută")
	}
	return msg, s.Store.Elevate(sess, timeNow().Add(stepTTL))
}

var errAccessCode = errors.New("codul a expirat sau a fost cerut de pe altă adresă IP: cere altul")

// useMailCode finishes a pending confirmation, after its code or link.
func (s *Server) useMailCode(u *store.User, c *store.AccessCode, ip string) (string, error) {
	p, ok := store.IPPrefix(ip)
	if !ok || p.String() != c.IP || c.UserID != u.ID || c.Purpose != purposeEnable && !strings.EqualFold(c.Email, u.Email) {
		return "", errAccessCode
	}
	if err := s.Store.UseAccessCode(c); err != nil {
		return "", errAccessCode
	}
	return s.confirmed(u, c.Sess, ip, c.Purpose, c.Email, "email")
}

func (s *Server) accessPage(w http.ResponseWriter, r *http.Request) {
	u, acc := user(r), accessFrom(r)
	token, _ := r.Context().Value(tokenKey).(string)
	w.Header().Set("Cache-Control", "no-store")
	data := map[string]any{
		"Full": acc.Level == accessFull, "View": acc.Level == accessView, "Until": acc.Until,
		"IP": clientIP(r), "TOTP": u.TOTPSecret != "", "MailOK": u.MailOK(), "Email": maskEmail(u.Email),
		"MailOn": s.Mailer != nil && s.Mailer.Addr != "", "Protected": s.protected(u), "On": s.ipConfirmOn(),
		"User": u.Name,
	}
	if c, err := s.Store.AccessCode(auth.TokenHash(token), timeNow()); err == nil {
		data["Sent"], data["SentTo"] = c.Purpose, maskEmail(c.Email)
	}
	if acc.Level == accessFull {
		own := func(cidr string) bool { return s.isOwnIP(r, cidr) }
		mine, err := s.Store.TrustedIPs(u.ID)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		data["Mine"], data["IsCurrent"], data["Elevated"] = trustedViews(mine, own), true, s.elevated(r)
		data["MyEmail"], data["Firewall"] = u.Email, s.FirewallRules != ""
		data["NeedPassword"] = u.Email == ""
		if u.IsAdmin() {
			if u.Email == "" {
				data["MyEmail"] = s.AdminEmail
			}
			all, _ := s.Store.TrustedIPs(0)
			var rest []store.TrustedIP
			for _, t := range all {
				if t.UserID != u.ID {
					rest = append(rest, t)
				}
			}
			data["Others"] = trustedViews(rest, func(string) bool { return false })
			users, _ := s.Store.Users()
			data["Users"], data["Me"] = users, u.ID
		}
	}
	s.render(w, r, "access", "IP-uri confirmate", data, "", "")
}

type trustedView struct {
	store.TrustedIP
	Current bool
}

func trustedViews(list []store.TrustedIP, current func(string) bool) []trustedView {
	var out []trustedView
	for _, t := range list {
		t.CIDR = strings.TrimSuffix(strings.TrimSuffix(t.CIDR, "/32"), "/128")
		out = append(out, trustedView{t, current(t.CIDR)})
	}
	return out
}

// isOwnIP reports whether the request comes from this prefix.
func (s *Server) isOwnIP(r *http.Request, cidr string) bool {
	p, ok := store.IPPrefix(clientIP(r))
	n, err := firewall.NormalizeSource(cidr)
	if !ok || err != nil {
		return false
	}
	c, err := netip.ParsePrefix(n)
	return err == nil && c.Contains(p.Addr())
}

func (s *Server) accessOp(w http.ResponseWriter, r *http.Request) {
	u, acc, ip := user(r), accessFrom(r), clientIP(r)
	token, _ := r.Context().Value(tokenKey).(string)
	sess := auth.TokenHash(token)
	full := acc.Level == accessFull
	purpose := purposeIP
	if full {
		purpose = purposeStep
	}
	var err error
	msg, to := "Salvat", accessURL
	switch op := r.PathValue("op"); {
	case op == "code":
		if !s.protected(u) || !u.MailOK() {
			err = errors.New("contul nu are o adresă de e-mail verificată")
			break
		}
		err, msg = s.sendAccessCode(r, u, sess, purpose, u.Email), "Codul a fost trimis pe "+maskEmail(u.Email)
	case op == "confirm":
		var c *store.AccessCode
		if c, err = s.Store.AccessCode(sess, timeNow()); err != nil {
			err = errAccessCode
			break
		}
		if err = s.Auth.Confirm(ip, func() bool {
			return s.Store.TryAccessCode(sess, codeTries) == nil &&
				auth.CSRFValid(c.CodeHash, codeHash(sess, strings.Join(strings.Fields(r.FormValue("code")), "")))
		}); err == nil {
			msg, err = s.useMailCode(u, c, ip)
		}
	case op == "totp":
		if !s.protected(u) || u.TOTPSecret == "" {
			err = errors.New("autentificarea în doi pași nu e activă")
			break
		}
		if err = s.Auth.Confirm(ip, func() bool { return s.Auth.UseCode(u, r.FormValue("code")) }); err == nil {
			msg, err = s.confirmed(u, sess, ip, purpose, "", "totp")
		}
	case op == "view" && !full:
		msg, to = "", viewURL
		if acc.Level == accessView {
			break
		}
		p, ok := store.IPPrefix(ip)
		if !ok {
			err, to = errAccessCode, accessURL
			break
		}
		now := timeNow()
		if err = s.Store.StartView(u.ID, sess, p.String(), now, now.Add(viewTTL)); err != nil {
			to = accessURL
			break
		}
		s.Store.AddAudit(u.Name, ip, "acces temporar de vizualizare, 30 min")
		if u.MailOK() && s.Mailer != nil {
			if merr := s.Mailer.SendTo(u.Email, "Acces temporar de vizualizare", fmt.Sprintf(
				"Cineva a intrat în contul tău de pe IP-ul neconfirmat %s și vede timp de 30 de minute doar starea site-urilor. Nu poate schimba nimic.\n\nDacă nu ești tu, schimbă-ți parola.\n", maskIP(ip))); merr != nil {
				log.Printf("anunț acces temporar pentru %s: %v", u.Name, merr)
			}
		}
	case !full:
		s.refuseAccess(w, r)
		return
	case op == "enable":
		err = s.accessEnable(r, u, sess)
		msg = "Codul a fost trimis; scrie-l mai jos ca să pornești confirmarea"
	case op == "add":
		err, msg = s.accessAdd(r, u), "Adresa a fost adăugată"
	case op == "delete":
		err, msg = s.accessDelete(r, u), "Adresa a fost ștearsă"
	case op == "mode" && u.IsAdmin():
		v := r.FormValue("on")
		switch {
		case v == "1":
			err, msg = s.Store.SetSetting(SettingIPConfirm, "on"), "Confirmarea adreselor IP e pornită pe server"
		case s.stepNeeded(r):
			err, to = errStep, accessURL+"#pas"
		default:
			err, msg = s.Store.SetSetting(SettingIPConfirm, "off"), "Confirmarea adreselor IP e oprită pentru toți utilizatorii"
		}
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, to, err, msg)
}

// accessEnable starts the check of the user's e-mail address, which turns
// the confirmation on for the account.
func (s *Server) accessEnable(r *http.Request, u *store.User, sess string) error {
	email, err := normEmail(r.FormValue("email"))
	if err != nil {
		return err
	}
	if email == "" {
		return errors.New("scrie adresa de e-mail")
	}
	if !strings.EqualFold(email, u.Email) {
		if s.stepNeeded(r) {
			return errStep
		}
		if err := s.Auth.Confirm(clientIP(r), func() bool { return s.Auth.CheckPassword(u, r.FormValue("password")) }); err != nil {
			return err
		}
		if o, err := s.Store.UserByEmail(email); err == nil && o.ID != u.ID {
			return errors.New("adresa de e-mail aparține altui utilizator")
		}
	}
	return s.sendAccessCode(r, u, sess, purposeEnable, email)
}

func (s *Server) accessAdd(r *http.Request, u *store.User) error {
	if !u.IsAdmin() && !s.protected(u) {
		return errors.New("pornește întâi confirmarea pentru contul tău")
	}
	if s.stepNeeded(r) {
		return errStep
	}
	target := u
	if v := r.FormValue("user"); v != "" && u.IsAdmin() {
		id, _ := strconv.ParseInt(v, 10, 64)
		t, err := s.Store.User(id)
		if err != nil {
			return err
		}
		target = t
	}
	p, err := TrustPrefix(r.FormValue("ip"))
	if err != nil {
		return err
	}
	note := []rune(strings.TrimSpace(r.FormValue("note")))
	if len(note) > 100 {
		note = note[:100]
	}
	if err := s.Store.AddTrustedIP(target.ID, p, string(note), "manual"); err != nil {
		return err
	}
	s.Store.AddAudit(u.Name, clientIP(r), "IP confirmat pentru "+target.Name+": "+p)
	s.trustedChanged()
	return nil
}

func (s *Server) accessDelete(r *http.Request, u *store.User) error {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	owner := u.ID
	if u.IsAdmin() {
		owner = 0 // anyone's
	}
	list, err := s.Store.TrustedIPs(owner)
	if err != nil {
		return err
	}
	for _, t := range list {
		if t.ID != id {
			continue
		}
		if t.UserID == u.ID && s.isOwnIP(r, t.CIDR) {
			return errors.New("nu poți șterge adresa de pe care ești conectat")
		}
		if err := s.Store.DeleteTrustedIP(id); err != nil {
			return err
		}
		s.Store.AddAudit(u.Name, clientIP(r), "IP șters pentru "+t.UserName+": "+t.CIDR)
		s.trustedChanged()
		return nil
	}
	return store.ErrNotFound
}

// accessLinkPage only shows a button: mail scanners open links, and the
// browser doesn't send the session cookie when coming from the webmail.
func (s *Server) accessLinkPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.render(w, r, "loginemail", "Confirmare", map[string]any{"Step": "access", "Token": r.URL.Query().Get("t")}, "", "")
}

func (s *Server) accessLink(w http.ResponseWriter, r *http.Request) {
	token := ""
	if c, err := r.Cookie(auth.CookieName); err == nil {
		token = c.Value
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	c, err := s.Store.AccessCodeByLink(auth.TokenHash(r.FormValue("t")), timeNow())
	u, _, ok := s.Auth.Session(token)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, "loginemail", "Confirmare", map[string]any{"Step": "access-bad"}, "", "Linkul a expirat sau a fost deja folosit.")
		return
	}
	if !ok || c.Sess != auth.TokenHash(token) {
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, "loginemail", "Confirmare", map[string]any{"Step": "access-other"}, "", "")
		return
	}
	msg, err := s.useMailCode(u, c, clientIP(r))
	back(w, r, accessURL, err, msg)
}

// viewPage is all that the 30 minutes without confirmation offer: the state
// of the sites. No settings, logs, names, addresses or weak points.
func (s *Server) viewPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.visibleHealth(r)
	if err != nil {
		http.Error(w, "starea nu poate fi citită", http.StatusInternalServerError)
		return
	}
	acc := accessFrom(r)
	data := map[string]any{"Hosts": list, "Until": acc.Until, "Limited": acc.Level != accessFull}
	if acc.Level == accessView {
		data["Left"] = int(acc.Until.Sub(timeNow()).Minutes()) + 1
	}
	down := 0
	for _, h := range list {
		if h.State == health.Down && !h.Off && !h.Site.Suspended {
			down++
		}
	}
	data["Down"] = down
	if user(r).IsAdmin() {
		read := s.SysInfo
		if read == nil {
			read = sysinfo.Reader{}.Read
		}
		data["Sys"] = read()
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Refresh", "60")
	s.render(w, r, "view", "Vizualizare", data, "", "")
}
