package store

import (
	"database/sql"
	"errors"
	"slices"
	"time"
)

// Roles: an admin manages everything; a client sees and manages only the
// sites assigned to it (files, databases, mail, cron, SFTP, backups), and
// cannot create or delete sites or change server settings.
const (
	RoleAdmin  = "admin"
	RoleClient = "client"
)

type User struct {
	ID          int64
	Name        string
	Hash        string
	Role        string
	TOTPSecret  string // empty = 2FA off
	TOTPPending string // secret being set up, not yet confirmed
	TOTPLast    int64  // step of the last accepted code (no replay)
	Recovery    string // hashes of unused recovery codes
	// Email receives login links. A client with an e-mail logs in only
	// through a link; an admin can use the link or the password.
	Email string
	// EmailVerified is the address the user proved to read (with a code or a
	// login link). Another one in Email has to be proven again.
	EmailVerified string
	// IPSeeded: the first address was already confirmed by itself.
	IPSeeded bool
}

// CanConfirm: the user has a way to confirm a new IP address, so asking for
// it can't lock them out.
func (u User) CanConfirm() bool { return u.TOTPSecret != "" || u.MailOK() }

// MailOK: the user's e-mail address is known to work.
func (u User) MailOK() bool { return u.Email != "" && u.Email == u.EmailVerified }

func (u User) IsAdmin() bool { return u.Role == RoleAdmin }

const userCols = `id, username, password_hash, role, totp_secret, totp_pending, totp_last, recovery, email, email_verified, ip_seeded`

func scanUser(r scanner) (*User, error) {
	var u User
	err := r.Scan(&u.ID, &u.Name, &u.Hash, &u.Role, &u.TOTPSecret, &u.TOTPPending, &u.TOTPLast, &u.Recovery, &u.Email, &u.EmailVerified, &u.IPSeeded)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// UserByEmail finds the user with this e-mail (case-insensitive).
func (s *Store) UserByEmail(email string) (*User, error) {
	if email == "" {
		return nil, ErrNotFound
	}
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM admins WHERE email != '' AND lower(email)=lower(?)`, email))
}

// SetEmail sets a user's login e-mail ("" removes it). Two users cannot
// share one address.
func (s *Store) SetEmail(id int64, email string) error {
	if email != "" {
		if u, err := s.UserByEmail(email); err == nil && u.ID != id {
			return errors.New("adresa de e-mail aparține altui utilizator")
		}
	}
	if _, err := s.db.Exec(`UPDATE admins SET email=? WHERE id=?`, email, id); err != nil {
		return err
	}
	// Links and codes on their way to the old address no longer work.
	_, err := s.db.Exec(`DELETE FROM login_tokens WHERE user_id=?`, id)
	return err
}

// CreateLoginToken stores a single-use e-mail login link (by hash).
func (s *Store) CreateLoginToken(hash string, userID int64, exp time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM login_tokens WHERE expires_at < ?`, time.Now().Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO login_tokens(token_hash, user_id, expires_at) VALUES(?,?,?)`, hash, userID, exp.Unix())
	return err
}

// UseLoginToken consumes a login link and returns its user.
func (s *Store) UseLoginToken(hash string) (int64, error) {
	var id, exp int64
	err := s.db.QueryRow(`DELETE FROM login_tokens WHERE token_hash=? RETURNING user_id, expires_at`, hash).Scan(&id, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if time.Now().Unix() > exp {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) UserByName(name string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM admins WHERE username=?`, name))
}

func (s *Store) User(id int64) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM admins WHERE id=?`, id))
}

func (s *Store) Users() ([]User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM admins ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// CreateUser adds a new user; the name must be free.
func (s *Store) CreateUser(name, hash, role string) (int64, error) {
	if _, err := s.UserByName(name); err == nil {
		return 0, errors.New("utilizatorul există deja")
	}
	res, err := s.db.Exec(`INSERT INTO admins(username, password_hash, role) VALUES(?,?,?)`, name, hash, role)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetPassword changes the password and ends the user's other sessions.
func (s *Store) SetPassword(id int64, hash, keepSessionHash string) error {
	if err := affected(s.db.Exec(`UPDATE admins SET password_hash=? WHERE id=?`, hash, id)); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM sessions WHERE admin_id=? AND token_hash<>?`, id, keepSessionHash)
	return err
}

func (s *Store) DeleteUser(id int64) error {
	return affected(s.db.Exec(`DELETE FROM admins WHERE id=?`, id))
}

func (s *Store) AdminCount() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM admins WHERE role='admin'`).Scan(&n)
	return n
}

func (s *Store) SetTOTPPending(id int64, secret string) error {
	return affected(s.db.Exec(`UPDATE admins SET totp_pending=? WHERE id=?`, secret, id))
}

// EnableTOTP moves the pending secret into use, with fresh recovery codes.
func (s *Store) EnableTOTP(id int64, step int64, recovery string) error {
	return affected(s.db.Exec(`UPDATE admins SET totp_secret=totp_pending, totp_pending='', totp_last=?, recovery=?
		WHERE id=? AND totp_pending<>''`, step, recovery, id))
}

func (s *Store) DisableTOTP(id int64) error {
	return affected(s.db.Exec(`UPDATE admins SET totp_secret='', totp_pending='', totp_last=0, recovery='' WHERE id=?`, id))
}

// UseTOTPStep records an accepted code. It fails if a code of the same or a
// later step was already used (two logins racing with one code).
func (s *Store) UseTOTPStep(id, step int64) error {
	return affected(s.db.Exec(`UPDATE admins SET totp_last=? WHERE id=? AND totp_last<?`, step, id, step))
}

// SetRecovery replaces the remaining recovery codes, only if they are still
// what the caller read (a code can be used once).
func (s *Store) SetRecovery(id int64, old, rest string) error {
	return affected(s.db.Exec(`UPDATE admins SET recovery=? WHERE id=? AND recovery=?`, rest, id, old))
}

// --- client site access ---

func (s *Store) UserSites(userID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT site_id FROM user_sites WHERE user_id=? ORDER BY site_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) SetUserSites(userID int64, siteIDs []int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM user_sites WHERE user_id=?`, userID); err != nil {
		return err
	}
	for _, id := range siteIDs {
		if _, err := tx.Exec(`INSERT INTO user_sites(user_id, site_id) VALUES(?,?)`, userID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SiteOwners lists the clients a site is assigned to.
func (s *Store) SiteOwners(siteID int64) ([]User, error) {
	all, err := s.Users()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(u User) bool { return u.IsAdmin() || !s.CanAccess(u.ID, siteID) }), nil
}

// ShareSite gives the clients of one site another one too.
func (s *Store) ShareSite(from, to int64) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO user_sites(user_id, site_id) SELECT user_id, ? FROM user_sites WHERE site_id=?`, to, from)
	return err
}

func (s *Store) CanAccess(userID, siteID int64) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM user_sites WHERE user_id=? AND site_id=?`, userID, siteID).Scan(&n)
	return n > 0
}

// --- audit log ---

type AuditEntry struct {
	At     time.Time
	User   string
	IP     string
	Action string
}

func (s *Store) AddAudit(user, ip, action string) {
	_, _ = s.db.Exec(`INSERT INTO audit(at, username, ip, action) VALUES(?,?,?,?)`, time.Now().Unix(), user, ip, action)
	// Keep the last 5000 entries.
	_, _ = s.db.Exec(`DELETE FROM audit WHERE id <= (SELECT MAX(id) - 5000 FROM audit)`)
}

func (s *Store) Audit(limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query(`SELECT at, username, ip, action FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&at, &e.User, &e.IP, &e.Action); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}
