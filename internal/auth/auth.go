// Package auth handles login (password, then TOTP when enabled), sessions
// and CSRF tokens.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/vadikonline1/shared-hosting/internal/guard"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

const (
	CookieName = "hpanel_session"
	SessionTTL = 12 * time.Hour
)

var (
	ErrBadLogin    = errors.New("utilizator sau parolă greșită")
	ErrRateLimited = errors.New("prea multe încercări, așteaptă câteva minute")
	ErrUseEmail    = errors.New("contul tău intră prin link pe e-mail: apasă „Intră cu link pe e-mail”")
)

// Cost is the bcrypt cost of new password hashes (tests lower it).
var Cost = 12

// LinkTTL is how long an e-mail login link works.
const LinkTTL = 15 * time.Minute

type Auth struct {
	st *store.Store

	mu       sync.Mutex
	failures map[string][]time.Time // by client IP
	pending  map[string]*pending    // 2FA logins waiting for a code, by token hash
	links    map[string][]time.Time // e-mail link requests, by "ip:" / "user:" key
	dummy    []byte

	// Now is the clock for TOTP checks (replaced in tests).
	Now func() time.Time

	// Guard, when set, keeps failures and bans in the database (see
	// package guard); otherwise a simple in-memory limit applies.
	Guard *guard.Guard
}

func New(st *store.Store) *Auth {
	// A real hash of a random password, compared against when the username
	// does not exist, so both paths cost the same bcrypt time.
	dummy, _ := bcrypt.GenerateFromPassword([]byte(RandomToken(16)), Cost)
	return &Auth{st: st, failures: map[string][]time.Time{}, links: map[string][]time.Time{}, pending: map[string]*pending{}, dummy: dummy, Now: time.Now}
}

func HashPassword(pw string) (string, error) {
	if len(pw) < 10 {
		return "", errors.New("parola trebuie să aibă cel puțin 10 caractere")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), Cost)
	return string(b), err
}

func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// pendingTTL is how long the second step (TOTP code) may take.
const pendingTTL = 5 * time.Minute

type pending struct {
	userID int64
	exp    time.Time
	tries  int
}

// Login checks credentials. Without 2FA it returns a session token. With 2FA
// it returns a short-lived pending token instead, to be completed by
// CompleteTOTP. Five failures from one IP within 10 minutes (password or
// code) lock that IP out for the rest of the window.
func (a *Auth) Login(ip, username, password string) (token, pendingToken string, err error) {
	if err := a.check(ip); err != nil {
		return "", "", err
	}
	u, err := a.st.UserByName(username)
	if err != nil {
		// Spend the same time as a real check so usernames can't be probed.
		bcrypt.CompareHashAndPassword(a.dummy, []byte(password))
		return "", "", a.failed(ip, ErrBadLogin)
	}
	if bcrypt.CompareHashAndPassword([]byte(u.Hash), []byte(password)) != nil {
		return "", "", a.failed(ip, ErrBadLogin)
	}
	if !u.IsAdmin() && u.Email != "" {
		return "", "", ErrUseEmail
	}
	return a.primaryOK(ip, u)
}

// primaryOK continues a login after the password or e-mail link: a 2FA
// code when enabled, else a session.
func (a *Auth) primaryOK(ip string, u *store.User) (token, pendingToken string, err error) {
	if u.TOTPSecret != "" {
		p := RandomToken(32)
		a.mu.Lock()
		for k, v := range a.pending {
			if time.Now().After(v.exp) {
				delete(a.pending, k)
			}
		}
		a.pending[hashToken(p)] = &pending{userID: u.ID, exp: time.Now().Add(pendingTTL)}
		a.mu.Unlock()
		return "", p, nil
	}
	a.succeeded(ip)
	token, err = a.newSession(u.ID)
	return token, "", err
}

var ErrBadCode = errors.New("cod greșit sau expirat")

// CompleteTOTP finishes a 2FA login with an authenticator code or a
// recovery code.
func (a *Auth) CompleteTOTP(ip, pendingToken, code string) (string, error) {
	if err := a.check(ip); err != nil {
		return "", err
	}
	key := hashToken(pendingToken)
	a.mu.Lock()
	p, ok := a.pending[key]
	if ok && time.Now().After(p.exp) {
		delete(a.pending, key)
		ok = false
	}
	a.mu.Unlock()
	if !ok {
		return "", errors.New("sesiunea de autentificare a expirat, reia autentificarea")
	}
	u, err := a.st.User(p.userID)
	if err != nil || u.TOTPSecret == "" {
		return "", ErrBadLogin
	}
	if a.UseCode(u, code) {
		a.succeeded(ip)
		return a.finish(key, u.ID)
	}
	err = a.failed(ip, ErrBadCode)
	a.mu.Lock()
	if p.tries++; p.tries >= 5 {
		delete(a.pending, key)
	}
	a.mu.Unlock()
	return "", err
}

func (a *Auth) finish(pendingKey string, userID int64) (string, error) {
	a.mu.Lock()
	delete(a.pending, pendingKey)
	a.mu.Unlock()
	return a.newSession(userID)
}

func (a *Auth) newSession(userID int64) (string, error) {
	token := RandomToken(32)
	if err := a.st.CreateSession(hashToken(token), userID, RandomToken(24), time.Now().Add(SessionTTL)); err != nil {
		return "", err
	}
	return token, nil
}

// CheckPassword verifies a user's current password (for sensitive changes).
func (a *Auth) CheckPassword(u *store.User, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(u.Hash), []byte(password)) == nil
}

// Confirm runs a check of who a logged-in user is (before a sensitive
// action), with failures counted like those of the login.
func (a *Auth) Confirm(ip string, ok func() bool) error {
	if err := a.check(ip); err != nil {
		return err
	}
	if !ok() {
		return a.failed(ip, errors.New("confirmarea nu e corectă, reîncearcă"))
	}
	a.succeeded(ip)
	return nil
}

// UseCode checks an authenticator or recovery code, which then no longer works.
func (a *Auth) UseCode(u *store.User, code string) bool {
	if u.TOTPSecret == "" {
		return false
	}
	if step, ok := CheckTOTP(u.TOTPSecret, code, a.Now(), u.TOTPLast); ok && a.st.UseTOTPStep(u.ID, step) == nil {
		return true
	}
	rest, ok := UseRecoveryCode(u.Recovery, code)
	return ok && a.st.SetRecovery(u.ID, u.Recovery, rest) == nil
}

// AllowCode limits confirmation codes sent by e-mail: 3 per user every 15 minutes.
func (a *Auth) AllowCode(userID int64) bool {
	return a.allowLink(fmt.Sprintf("code:%d", userID), 3, LinkTTL)
}

// AllowAccessCode limits the codes that confirm an address: 3 for one
// address every 15 minutes, 10 an hour in all.
func (a *Auth) AllowAccessCode(userID int64, ip string) bool {
	return a.allowLink(fmt.Sprintf("access:%d:%s", userID, ip), 3, LinkTTL) && a.allowLink(fmt.Sprintf("access:%d", userID), 10, time.Hour)
}

// AllowTest limits test messages to notification channels: 15 per user every hour.
func (a *Auth) AllowTest(userID int64) bool {
	return a.allowLink(fmt.Sprintf("test:%d", userID), 15, time.Hour)
}

// RandomDigits is a code to type in.
func RandomDigits(n int) string {
	out := make([]byte, 0, n)
	for b := make([]byte, 1); len(out) < n; {
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		if b[0] < 250 {
			out = append(out, '0'+b[0]%10)
		}
	}
	return string(out)
}

// Session resolves a cookie token to its user and CSRF token.
func (a *Auth) Session(token string) (*store.User, string, bool) {
	if token == "" {
		return nil, "", false
	}
	id, csrf, err := a.st.Session(hashToken(token))
	if err != nil {
		return nil, "", false
	}
	u, err := a.st.User(id)
	if err != nil {
		return nil, "", false
	}
	return u, csrf, true
}

// TokenHash is how a session token is stored (to keep it on password change).
func TokenHash(token string) string { return hashToken(token) }

func (a *Auth) Logout(token string) { _ = a.st.DeleteSession(hashToken(token)) }

func CSRFValid(expected, got string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(got)) == 1
}

// AllowMailInfo limits the mails with mailbox settings: at most 30 per hour
// from one site, so that nobody's address can be flooded with them.
func (a *Auth) AllowMailInfo(siteID int64) bool {
	return a.allowLink(fmt.Sprintf("mailinfo:%d", siteID), 30, time.Hour)
}

// RequestLink makes a single-use login link token for the user with this
// e-mail. Unknown addresses return no token and no error, so the answer
// does not reveal who has an account. At most 3 links per user every 15
// minutes and 10 per IP per hour.
func (a *Auth) RequestLink(ip, email string) (*store.User, string, error) {
	if err := a.check(ip); err != nil {
		return nil, "", err
	}
	if !a.allowLink("ip:"+ip, 10, time.Hour) {
		return nil, "", ErrRateLimited
	}
	u, err := a.st.UserByEmail(strings.TrimSpace(email))
	if err != nil {
		return nil, "", nil
	}
	if !a.allowLink(fmt.Sprintf("user:%d", u.ID), 3, LinkTTL) {
		return nil, "", ErrRateLimited
	}
	tok := RandomToken(32)
	if err := a.st.CreateLoginToken(hashToken(tok), u.ID, time.Now().Add(LinkTTL)); err != nil {
		return nil, "", err
	}
	return u, tok, nil
}

func (a *Auth) allowLink(key string, max int, window time.Duration) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-window)
	var keep []time.Time
	for _, t := range a.links[key] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= max {
		a.links[key] = keep
		return false
	}
	a.links[key] = append(keep, time.Now())
	return true
}

var ErrBadLink = errors.New("linkul de autentificare e invalid, a fost deja folosit sau a expirat (15 minute)")

// LoginWithLink consumes an e-mail link; 2FA still applies.
func (a *Auth) LoginWithLink(ip, token string) (string, string, error) {
	if err := a.check(ip); err != nil {
		return "", "", err
	}
	id, err := a.st.UseLoginToken(hashToken(token))
	if err != nil {
		return "", "", a.failed(ip, ErrBadLink)
	}
	u, err := a.st.User(id)
	if err != nil {
		return "", "", ErrBadLink
	}
	return a.primaryOK(ip, u)
}

func (a *Auth) check(ip string) error {
	if a.Guard != nil {
		return a.Guard.Attempt(ip, "panel")
	}
	if a.limited(ip) {
		return ErrRateLimited
	}
	return nil
}

// failed records a failure and returns the error to show: the block when
// this failure locked the IP out, else err.
func (a *Auth) failed(ip string, err error) error {
	if a.Guard != nil {
		if b := a.Guard.Fail(ip, "panel"); b != nil {
			return b
		}
		return err
	}
	a.fail(ip)
	return err
}

func (a *Auth) succeeded(ip string) {
	if a.Guard != nil {
		a.Guard.Success(ip)
	}
}

func (a *Auth) limited(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	var keep []time.Time
	for _, t := range a.failures[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	a.failures[ip] = keep
	return len(keep) >= 5
}

func (a *Auth) fail(ip string) {
	a.mu.Lock()
	a.failures[ip] = append(a.failures[ip], time.Now())
	a.mu.Unlock()
}
