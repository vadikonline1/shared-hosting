// Package auth handles admin login, sessions and CSRF tokens.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

const (
	CookieName = "hpanel_session"
	SessionTTL = 12 * time.Hour
)

var (
	ErrBadLogin    = errors.New("utilizator sau parolă greșită")
	ErrRateLimited = errors.New("prea multe încercări, așteaptă câteva minute")
)

type Auth struct {
	st *store.Store

	mu       sync.Mutex
	failures map[string][]time.Time // by client IP
	dummy    []byte
}

func New(st *store.Store) *Auth {
	// A real hash of a random password, compared against when the username
	// does not exist, so both paths cost the same bcrypt time.
	dummy, _ := bcrypt.GenerateFromPassword([]byte(RandomToken(16)), 12)
	return &Auth{st: st, failures: map[string][]time.Time{}, dummy: dummy}
}

func HashPassword(pw string) (string, error) {
	if len(pw) < 10 {
		return "", errors.New("parola trebuie să aibă cel puțin 10 caractere")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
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

// Login checks credentials and returns a new session token. Five failures
// from one IP within 10 minutes lock that IP out for the rest of the window.
func (a *Auth) Login(ip, username, password string) (token string, err error) {
	if a.limited(ip) {
		return "", ErrRateLimited
	}
	id, hash, err := a.st.AdminByName(username)
	if err != nil {
		// Spend the same time as a real check so usernames can't be probed.
		bcrypt.CompareHashAndPassword(a.dummy, []byte(password))
		a.fail(ip)
		return "", ErrBadLogin
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		a.fail(ip)
		return "", ErrBadLogin
	}
	token = RandomToken(32)
	if err := a.st.CreateSession(hashToken(token), id, RandomToken(24), time.Now().Add(SessionTTL)); err != nil {
		return "", err
	}
	return token, nil
}

// Session resolves a cookie token to the session's CSRF token.
func (a *Auth) Session(token string) (csrf string, ok bool) {
	if token == "" {
		return "", false
	}
	_, csrf, err := a.st.Session(hashToken(token))
	return csrf, err == nil
}

func (a *Auth) Logout(token string) { _ = a.st.DeleteSession(hashToken(token)) }

func CSRFValid(expected, got string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(got)) == 1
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
