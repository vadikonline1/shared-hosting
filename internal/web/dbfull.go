package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Full access in pgAdmin: Backup, Restore, Import/Export, Maintenance and PSQL
// for ten minutes, after the user proves again who they are.
//
// These tools can run shell commands (psql's "\!"), so they never run in the
// shared pgAdmin, which holds every database's password. Each unlock gets its
// own temporary pgAdmin (hpanel-pgadmin-full@N), a throwaway Linux user that
// is only ever given the password of that one database, and which systemd
// kills with everything it started.
const (
	fullTTL = 10 * time.Minute
	// An instance lives at most 640 s from its last start (the unit's
	// RuntimeMaxSec plus stopping), and the last start can be as late as the
	// end of the lease. Until then its place goes to no other database: code
	// left behind by one client would see the next one's password.
	fullCooldown = 11 * time.Minute
	settingFull  = "dbfull_leases"
	codeTTL      = 10 * time.Minute
)

type fullLease struct {
	Slot  int
	DB    int64
	Name  string
	User  int64
	Sess  string // hash of the panel session that unlocked it
	Start time.Time
	Until time.Time
}

type mailCode struct {
	code  string
	exp   time.Time
	tries int
}

type fullState struct {
	mu     sync.Mutex
	loaded bool
	leases []fullLease
	codes  map[string]*mailCode // user and database
}

func (s *Server) fullLoad() {
	f := &s.DBAdmin.full
	if !f.loaded {
		f.loaded, f.codes = true, map[string]*mailCode{}
		// Kept over a panel restart: the instances live on.
		_ = json.Unmarshal([]byte(s.Store.Setting(settingFull)), &f.leases)
	}
}

// fullLease is the user's running lease on a database (nil: none). With a
// session given, only the one that unlocked it counts.
func (s *Server) fullLease(d *store.Database, userID int64, sess string) *fullLease {
	f := &s.DBAdmin.full
	f.mu.Lock()
	defer f.mu.Unlock()
	s.fullLoad()
	for _, l := range f.leases {
		if l.DB == d.ID && l.Name == d.Name && l.User == userID && (sess == "" || l.Sess == sess) && timeNow().Before(l.Until) {
			return &l
		}
	}
	return nil
}

var errFullBusy = errors.New("toate sesiunile de acces complet sunt ocupate, reîncearcă peste câteva minute")

// fullOpen reserves an instance. The caller has checked who the user is.
func (s *Server) fullOpen(d *store.Database, userID int64, sess string) (*fullLease, error) {
	f := &s.DBAdmin.full
	f.mu.Lock()
	defer f.mu.Unlock()
	s.fullLoad()
	now := timeNow()
	busy := map[int]bool{}
	keep := f.leases[:0:0]
	mine, slot := -1, -1
	for _, l := range f.leases {
		if now.After(l.Until.Add(fullCooldown)) {
			continue
		}
		same := l.DB == d.ID && l.Name == d.Name
		switch {
		case l.User == userID && now.Before(l.Until):
			if !same {
				return nil, errors.New("ai deja acces complet deschis la baza " + l.Name + ", așteaptă să expire")
			}
			l.Sess = sess // unlocked again from another browser, same end
			mine = len(keep)
		case same && !now.Before(l.Until) && slot < 0:
			slot = l.Slot // what is left there belongs to this database
			continue
		}
		busy[l.Slot] = true
		keep = append(keep, l)
	}
	if mine < 0 {
		for i := range s.DBAdmin.FullSockets {
			if slot < 0 && !busy[i] {
				slot = i
			}
		}
		if slot < 0 {
			return nil, errFullBusy
		}
		mine = len(keep)
		keep = append(keep, fullLease{Slot: slot, DB: d.ID, Name: d.Name, User: userID, Sess: sess, Start: now, Until: now.Add(fullTTL)})
	}
	b, _ := json.Marshal(keep)
	if err := s.Store.SetSetting(settingFull, string(b)); err != nil {
		return nil, err
	}
	f.leases = keep
	l := keep[mine]
	return &l, nil
}

// fullMethod: how the user confirms who they are.
func (s *Server) fullMethod(u *store.User) string {
	switch {
	case u.TOTPSecret != "":
		return "totp"
	case !u.IsAdmin() && u.Email != "":
		return "email" // logs in by e-mail link and may not know a password
	}
	return "password"
}

func codeKey(u *store.User, d *store.Database) string { return fmt.Sprintf("%d:%d", u.ID, d.ID) }

func (s *Server) fullMailCode(u *store.User, d *store.Database, ip string) error {
	if s.Mailer == nil {
		return errors.New("trimiterea de e-mail nu e configurată pe server")
	}
	if !s.Auth.AllowCode(u.ID) {
		return auth.ErrRateLimited
	}
	c := auth.RandomDigits(8)
	f := &s.DBAdmin.full
	f.mu.Lock()
	s.fullLoad()
	f.codes[codeKey(u, d)] = &mailCode{code: c, exp: timeNow().Add(codeTTL)}
	f.mu.Unlock()
	return s.Mailer.SendTo(u.Email, "Cod de confirmare", fmt.Sprintf(
		"Bună, %s,\n\nCodul pentru acces complet la baza de date %s este:\n\n%s\n\nE valabil 10 minute. Cererea a venit de la IP-ul %s. Dacă nu ai cerut-o tu, schimbă accesul la panel.\n", u.Name, d.Name, c, ip))
}

func (s *Server) fullCheckCode(u *store.User, d *store.Database, code string) bool {
	f := &s.DBAdmin.full
	f.mu.Lock()
	defer f.mu.Unlock()
	s.fullLoad()
	k := codeKey(u, d)
	c := f.codes[k]
	if c == nil || timeNow().After(c.exp) {
		delete(f.codes, k)
		return false
	}
	c.tries++
	ok := auth.CSRFValid(c.code, code)
	if ok || c.tries >= 5 {
		delete(f.codes, k)
	}
	return ok
}

// dbFull shows the confirmation page and, on POST, checks it and opens the
// ten minutes.
func (s *Server) dbFull(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "db")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	d, err := s.Store.Database(id)
	if err != nil || d.SiteID != site.ID || !s.DBAdmin.Full(*d) {
		http.NotFound(w, r)
		return
	}
	u := user(r)
	token, _ := r.Context().Value(tokenKey).(string)
	sess := auth.TokenHash(token)
	page := fmt.Sprintf("/sites/%d/db/%d/full", site.ID, d.ID)
	method := s.fullMethod(u)
	if r.Method == http.MethodPost {
		ip := clientIP(r)
		if r.FormValue("op") == "code" && method == "email" {
			back(w, r, page, s.fullMailCode(u, d, ip), "Codul a fost trimis pe "+u.Email)
			return
		}
		err := s.Auth.Confirm(ip, func() bool {
			switch method {
			case "email":
				return s.fullCheckCode(u, d, r.FormValue("code"))
			case "password":
				return s.Auth.CheckPassword(u, r.FormValue("password"))
			}
			return s.Auth.UseCode(u, r.FormValue("code"))
		})
		var l *fullLease
		if err == nil {
			l, err = s.fullOpen(d, u.ID, sess)
		}
		if err != nil {
			back(w, r, page, err, "")
			return
		}
		log.Printf("dbadmin: acces complet %s pentru %s până la %s", d.Name, u.Name, l.Until.Format(time.TimeOnly))
		s.Store.AddAudit(u.Name, ip, "pgAdmin acces complet 10 min "+d.Name)
		back(w, r, page, nil, "Acces complet deschis până la "+l.Until.Format("15:04"))
		return
	}
	data := map[string]any{"Site": site, "DB": d, "Method": method, "Email": u.Email}
	if l := s.fullLease(d, u.ID, sess); l != nil {
		data["Lease"], data["Left"] = l, int(l.Until.Sub(timeNow()).Minutes())+1
	}
	s.render(w, r, "dbfull", d.Name+" · acces complet", data, "", "")
}

// Full: the ten-minute access can be offered for this database.
func (a *DBAdmin) Full(d store.Database) bool {
	return a.Tool(d) == "pgAdmin" && len(a.FullSockets) > 0
}
