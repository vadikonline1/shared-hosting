// Package uninstall protects the complete removal of the panel with a code
// sent by e-mail.
//
// The code belongs to root, not to the panel: hpanel-uninstall-request.service
// makes it, mails it to the address given at install time (/etc/hpanel, which
// the panel cannot change), keeps only its hash in a file the panel cannot
// read and checks what was typed. The panel only passes on requests, so an
// attacker who controls it cannot start the removal by himself.
package uninstall

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	CodeTTL    = 10 * time.Minute
	MaxTries   = 5
	Resend     = time.Minute // between two codes
	codeDigits = 8

	OpCode    = "code"    // make and mail a code
	OpConfirm = "confirm" // check it and start the removal
)

// Paths are the files the two halves share.
type Paths struct {
	Spool  string // requests, written by the panel
	State  string // root's answer, read by the panel
	Secret string // the code's hash, root only
}

func NewPaths(dataDir, stateDir string) Paths {
	return Paths{
		Spool:  filepath.Join(dataDir, "run", "uninstall"),
		State:  filepath.Join(stateDir, "uninstall.json"),
		Secret: filepath.Join(stateDir, "uninstall-code"),
	}
}

// Request is what the panel asks for.
type Request struct {
	ID   string `json:"id"`
	Op   string `json:"op"`
	Code string `json:"code,omitempty"`
	// KeepBackups goes with OpCode: the mail says what the code will delete.
	KeepBackups bool   `json:"keep_backups,omitempty"`
	User        string `json:"user,omitempty"` // for the mail
	IP          string `json:"ip,omitempty"`
}

var (
	idRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	codeRe = regexp.MustCompile(`^[0-9]{8}$`)
	infoRe = regexp.MustCompile(`^[\pL\pN .:@_-]{0,80}$`)
)

func (r Request) validate() error {
	if !idRe.MatchString(r.ID) || !infoRe.MatchString(r.User) || !infoRe.MatchString(r.IP) {
		return errors.New("cerere invalidă")
	}
	switch r.Op {
	case OpCode:
	case OpConfirm:
		if !codeRe.MatchString(r.Code) {
			return errors.New("codul are 8 cifre")
		}
	default:
		return errors.New("cerere invalidă")
	}
	return nil
}

// State is root's answer to the last request.
type State struct {
	Request     string    `json:"request"`
	Error       string    `json:"error,omitempty"`
	Email       string    `json:"email,omitempty"`
	Expires     time.Time `json:"expires"` // zero: no code is waiting
	KeepBackups bool      `json:"keep_backups,omitempty"`
	Started     bool      `json:"started,omitempty"`
}

// Waiting reports whether a code was sent and still works.
func (s State) Waiting(now time.Time) bool { return !s.Started && now.Before(s.Expires) }

// Available: root's half is installed.
func (p Paths) Available() bool {
	fi, err := os.Stat(p.Spool)
	return p.Spool != "" && err == nil && fi.IsDir()
}

// ReadState is the zero State when there is none.
func (p Paths) ReadState() (st State) {
	if b, err := readFile(p.State); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// Submit passes a request to root (panel side).
func (p Paths) Submit(r Request) error {
	if err := r.validate(); err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	// Written next to the spool and renamed in: root never sees half a file.
	tmp := filepath.Join(filepath.Dir(p.Spool), ".uninstall-"+r.ID)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(p.Spool, r.ID+".json")); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Wait returns root's answer to request id.
func (p Paths) Wait(id string, timeout time.Duration) (State, error) {
	for end := time.Now().Add(timeout); ; time.Sleep(200 * time.Millisecond) {
		if st := p.ReadState(); st.Request == id {
			if st.Error != "" {
				return st, errors.New(st.Error)
			}
			return st, nil
		}
		if time.Now().After(end) {
			return State{}, errors.New("serverul nu a răspuns la cerere; vezi journalctl -u hpanel-uninstall-request")
		}
	}
}

// secret is the code that waits. Sent outlives it, to space out the mails.
type secret struct {
	Salt        string    `json:"salt"`
	Hash        string    `json:"hash"`
	Sent        time.Time `json:"sent"`
	Expires     time.Time `json:"expires"`
	Tries       int       `json:"tries"`
	KeepBackups bool      `json:"keep_backups"`
}

func hashCode(salt, code string) string {
	h := sha256.Sum256([]byte(salt + ":" + code))
	return hex.EncodeToString(h[:])
}

// Guard is the root half.
type Guard struct {
	Paths Paths
	Gid   int    // group that may read the state
	Host  string // the panel's address, for the mail
	Email string // where the code goes
	Send  func(to, subject, body string) error
	// Start runs the removal in the background.
	Start func(keepBackups bool) error
	Now   func() time.Time
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Guard) load() (s secret) {
	if b, err := readFile(g.Paths.Secret); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func (g *Guard) store(s secret) error {
	b, _ := json.Marshal(s)
	return writeAtomic(g.Paths.Secret, b, 0o600, -1)
}

// SendCode makes a new code and mails it; the one before stops working.
func (g *Guard) SendCode(keepBackups bool, from string) (time.Time, error) {
	now := g.now()
	if g.Email == "" {
		return time.Time{}, errors.New("nu există un e-mail de administrator în configurația serverului")
	}
	if old := g.load(); !old.Sent.IsZero() && now.Sub(old.Sent) >= 0 && now.Sub(old.Sent) < Resend {
		return time.Time{}, errors.New("un cod tocmai a fost trimis; poți cere altul după un minut")
	}
	code, salt := digits(codeDigits), digits(32)
	s := secret{Salt: salt, Hash: hashCode(salt, code), Sent: now, Expires: now.Add(CodeTTL), KeepBackups: keepBackups}
	backups := "Se șterg și backupurile locale."
	if keepBackups {
		backups = "Backupurile locale rămân în /var/backups/hpanel."
	}
	// Before the mail, so a failure to save never leaves a code in use.
	if err := g.store(s); err != nil {
		return time.Time{}, err
	}
	err := g.Send(g.Email, "Cod pentru ștergerea completă a panelului", fmt.Sprintf(
		"S-a cerut ȘTERGEREA COMPLETĂ a panelului de pe %s: toate site-urile, bazele de date, căsuțele de e-mail și panelul însuși. %s Ștergerea nu poate fi anulată.\n\nCodul este:\n\n%s\n\nE valabil %d minute.\n\nCerere făcută de %s.\n\nDacă nu ai cerut tu asta, NU da codul nimănui și schimbă imediat parola panelului: cineva a intrat în contul de administrator.\n",
		g.Host, backups, code, int(CodeTTL.Minutes()), from))
	if err != nil {
		_ = g.store(secret{})
		return time.Time{}, fmt.Errorf("e-mailul cu codul nu a putut fi trimis: %v", err)
	}
	return s.Expires, nil
}

// Check consumes the code; keepBackups is what was chosen when it was made.
func (g *Guard) Check(code string) (keepBackups bool, err error) {
	s := g.load()
	if s.Hash == "" || !g.now().Before(s.Expires) {
		return false, errors.New("codul a expirat sau nu a fost cerut; cere unul nou")
	}
	if s.Tries >= MaxTries {
		return false, errors.New("prea multe încercări greșite; cere un cod nou")
	}
	ok := subtle.ConstantTimeCompare([]byte(hashCode(s.Salt, strings.TrimSpace(code))), []byte(s.Hash)) == 1
	s.Tries++
	left := MaxTries - s.Tries
	if ok || left <= 0 {
		s.Hash = ""
	}
	// Not counted means not checked.
	if err := g.store(s); err != nil {
		return false, err
	}
	if ok {
		return s.KeepBackups, nil
	}
	if left <= 0 {
		return false, errors.New("prea multe încercări greșite; cere un cod nou")
	}
	return false, fmt.Errorf("cod greșit; mai ai %d încercări", left)
}

// Apply answers the panel's requests and removes them.
func (g *Guard) Apply() error {
	ents, err := os.ReadDir(g.Paths.Spool)
	if err != nil {
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for i, e := range ents {
		p := filepath.Join(g.Paths.Spool, e.Name())
		b, err := readFile(p)
		if e.IsDir() {
			err = errors.New("cerere invalidă")
			_ = os.RemoveAll(p)
		} else {
			_ = os.Remove(p)
		}
		var r Request
		if err != nil || i >= 10 || json.Unmarshal(b, &r) != nil || !idRe.MatchString(r.ID) {
			continue
		}
		b, _ = json.Marshal(g.handle(r))
		if err := writeAtomic(g.Paths.State, b, 0o640, g.Gid); err != nil {
			return err
		}
	}
	return nil
}

func (g *Guard) handle(r Request) State {
	st := g.Paths.ReadState()
	st.Request, st.Error, st.Email = r.ID, "", g.Email
	err := r.validate()
	switch {
	case err != nil:
	case st.Started:
		err = errors.New("ștergerea a pornit deja")
	case r.Op == OpCode:
		var exp time.Time
		if exp, err = g.SendCode(r.KeepBackups, fmt.Sprintf("%s, din panel, de la IP-ul %s", r.User, r.IP)); err == nil {
			st.Expires, st.KeepBackups = exp, r.KeepBackups
		}
	default:
		var keep bool
		if keep, err = g.Check(r.Code); err == nil {
			if err = g.Start(keep); err == nil {
				st.Started = true
			} else {
				err = fmt.Errorf("ștergerea nu a putut porni: %v", err)
			}
		}
	}
	if g.load().Hash == "" {
		st.Expires = time.Time{}
	}
	if err != nil {
		st.Error = err.Error()
	}
	return st
}

func digits(n int) string {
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

// readFile refuses links and anything that is not a small regular file: the
// spool belongs to the panel.
func readFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return nil, errors.New("fișier refuzat")
	}
	return io.ReadAll(io.LimitReader(f, 4096))
}

func writeAtomic(path string, b []byte, mode os.FileMode, gid int) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".uninstall-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil && gid >= 0 {
		err = tmp.Chown(-1, gid)
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
