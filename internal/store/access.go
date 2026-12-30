package store

import (
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// TrustedIP is an address a user has confirmed: full access to the panel, and
// the SSH (admins) and SFTP ports open for it in the firewall.
type TrustedIP struct {
	ID       int64
	UserID   int64
	UserName string
	Role     string
	CIDR     string // canonical prefix
	Note     string
	Via      string // first, email, totp, link, manual, cli
	Created  time.Time
	LastSeen time.Time // zero = never used
}

// MaxTrustedIPs of one user.
const MaxTrustedIPs = 20

// AccessCode is a pending confirmation, sent by e-mail to one session.
type AccessCode struct {
	Sess     string // hash of the session that asked
	UserID   int64
	Purpose  string
	IP       string
	Email    string
	CodeHash string
	LinkHash string
	Expires  time.Time
	Tries    int
}

const accessSchema = `
CREATE TABLE trusted_ips (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  cidr TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  via TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0,
  UNIQUE(user_id, cidr)
);
CREATE TABLE access_codes (
  sess TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  ip TEXT NOT NULL,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  link_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE view_access (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  sess TEXT NOT NULL,
  ip TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  until INTEGER NOT NULL
);`

// migrateAccess creates the tables. On a panel that is already in use, the
// address each user last worked from (the audit has only logged-in actions)
// counts as confirmed, so an update locks nobody out.
func migrateAccess(db *sql.DB) error {
	if err := addColumns(db, "admins", map[string]string{
		"email_verified": "TEXT NOT NULL DEFAULT ''",
		"ip_seeded":      "INTEGER NOT NULL DEFAULT 0",
	}); err != nil {
		return err
	}
	if err := addColumns(db, "sessions", map[string]string{"elevated_until": "INTEGER NOT NULL DEFAULT 0"}); err != nil {
		return err
	}
	have, err := hasColumn(db, "trusted_ips", "cidr")
	if err != nil || have {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(accessSchema); err != nil {
		return err
	}
	now := time.Now()
	rows, err := tx.Query(`SELECT a.id, u.ip, MAX(u.at) FROM audit u JOIN admins a ON a.username=u.username
		WHERE u.ip<>'' AND u.at > ? GROUP BY a.id, u.ip ORDER BY MAX(u.at) DESC`, now.AddDate(0, 0, -90).Unix())
	if err != nil {
		return err
	}
	type seen struct {
		id, at int64
		cidr   string
	}
	var last []seen
	done := map[int64]bool{}
	for rows.Next() {
		var x seen
		var ip string
		if err := rows.Scan(&x.id, &ip, &x.at); err != nil {
			rows.Close()
			return err
		}
		if p, ok := IPPrefix(ip); ok && !done[x.id] {
			done[x.id], x.cidr = true, p.String()
			last = append(last, x)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, x := range last {
		if _, err := tx.Exec(`INSERT INTO trusted_ips(user_id, cidr, via, created_at, last_seen) VALUES(?,?,'first',?,?)`, x.id, x.cidr, now.Unix(), x.at); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE admins SET ip_seeded=1 WHERE id=?`, x.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// IPPrefix is what confirming an address covers: the IPv4 address, or the
// IPv6 /64 (one connection; systems change the rest of the address by
// themselves every day).
func IPPrefix(ip string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	bits := 32
	if a.Is6() && !a.IsLoopback() {
		bits = 64
	} else if a.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

// TrustedIPs lists the confirmed addresses of one user (0 = everyone's).
func (s *Store) TrustedIPs(userID int64) ([]TrustedIP, error) {
	rows, err := s.db.Query(`SELECT t.id, t.user_id, a.username, a.role, t.cidr, t.note, t.via, t.created_at, t.last_seen
		FROM trusted_ips t JOIN admins a ON a.id=t.user_id WHERE ?=0 OR t.user_id=? ORDER BY a.username, t.last_seen DESC, t.id`, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrustedIP
	for rows.Next() {
		var t TrustedIP
		var created, seen int64
		if err := rows.Scan(&t.ID, &t.UserID, &t.UserName, &t.Role, &t.CIDR, &t.Note, &t.Via, &created, &seen); err != nil {
			return nil, err
		}
		t.Created, t.LastSeen = time.Unix(created, 0), timeOrZero(seen)
		out = append(out, t)
	}
	return out, rows.Err()
}

// AddTrustedIP saves a confirmed prefix; one that is already there stays.
func (s *Store) AddTrustedIP(userID int64, cidr, note, via string) error {
	list, err := s.TrustedIPs(userID)
	if err != nil {
		return err
	}
	for _, t := range list {
		if t.CIDR == cidr {
			return nil
		}
	}
	if len(list) >= MaxTrustedIPs {
		return errors.New("sunt deja 20 de adrese confirmate: șterge una pe care nu o mai folosești")
	}
	_, err = s.db.Exec(`INSERT INTO trusted_ips(user_id, cidr, note, via, created_at) VALUES(?,?,?,?,?)
		ON CONFLICT(user_id, cidr) DO NOTHING`, userID, cidr, note, via, time.Now().Unix())
	return err
}

// SeedTrustedIP confirms the first address a user ever connects from. It
// works once per user: true when this call did it.
func (s *Store) SeedTrustedIP(userID int64, cidr string) (bool, error) {
	err := affected(s.db.Exec(`UPDATE admins SET ip_seeded=1 WHERE id=? AND ip_seeded=0`, userID))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, s.AddTrustedIP(userID, cidr, "", "first")
}

func (s *Store) DeleteTrustedIP(id int64) error {
	return affected(s.db.Exec(`DELETE FROM trusted_ips WHERE id=?`, id))
}

func (s *Store) TouchTrustedIP(id int64, at time.Time) {
	_, _ = s.db.Exec(`UPDATE trusted_ips SET last_seen=? WHERE id=?`, at.Unix(), id)
}

// VerifyEmail records that the user reads this mailbox (and sets it as
// theirs, if it isn't yet).
func (s *Store) VerifyEmail(id int64, email string) error {
	u, err := s.User(id)
	if err != nil {
		return err
	}
	if !strings.EqualFold(u.Email, email) {
		if err := s.SetEmail(id, email); err != nil {
			return err
		}
	}
	return affected(s.db.Exec(`UPDATE admins SET email_verified=email WHERE id=?`, id))
}

// SaveAccessCode replaces the session's pending confirmation.
func (s *Store) SaveAccessCode(c AccessCode) error {
	if _, err := s.db.Exec(`DELETE FROM access_codes WHERE expires_at < ?`, time.Now().Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT OR REPLACE INTO access_codes(sess, user_id, purpose, ip, email, code_hash, link_hash, expires_at) VALUES(?,?,?,?,?,?,?,?)`,
		c.Sess, c.UserID, c.Purpose, c.IP, c.Email, c.CodeHash, c.LinkHash, c.Expires.Unix())
	return err
}

func (s *Store) accessCode(where string, arg any, now time.Time) (*AccessCode, error) {
	var c AccessCode
	var exp int64
	err := s.db.QueryRow(`SELECT sess, user_id, purpose, ip, email, code_hash, link_hash, expires_at, tries FROM access_codes WHERE `+where+` AND expires_at > ?`, arg, now.Unix()).
		Scan(&c.Sess, &c.UserID, &c.Purpose, &c.IP, &c.Email, &c.CodeHash, &c.LinkHash, &exp, &c.Tries)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	c.Expires = time.Unix(exp, 0)
	return &c, err
}

// AccessCode is the session's pending confirmation.
func (s *Store) AccessCode(sess string, now time.Time) (*AccessCode, error) {
	return s.accessCode("sess=?", sess, now)
}

// AccessCodeByLink finds a pending confirmation by its link.
func (s *Store) AccessCodeByLink(linkHash string, now time.Time) (*AccessCode, error) {
	return s.accessCode("link_hash=?", linkHash, now)
}

// TryAccessCode counts an attempt; after max the code is gone.
func (s *Store) TryAccessCode(sess string, max int) error {
	return affected(s.db.Exec(`UPDATE access_codes SET tries=tries+1 WHERE sess=? AND tries<?`, sess, max))
}

// UseAccessCode removes a confirmation; only one caller succeeds.
func (s *Store) UseAccessCode(c *AccessCode) error {
	return affected(s.db.Exec(`DELETE FROM access_codes WHERE sess=? AND link_hash=?`, c.Sess, c.LinkHash))
}

// Elevate lets a session open access to other addresses until the given time.
func (s *Store) Elevate(sess string, until time.Time) error {
	return affected(s.db.Exec(`UPDATE sessions SET elevated_until=? WHERE token_hash=?`, until.Unix(), sess))
}

func (s *Store) ElevatedUntil(sess string) time.Time {
	var n int64
	_ = s.db.QueryRow(`SELECT elevated_until FROM sessions WHERE token_hash=?`, sess).Scan(&n)
	return timeOrZero(n)
}

// ErrViewLimit: the user had all the view-only sessions allowed in a day.
var ErrViewLimit = errors.New("accesul temporar a fost folosit deja de 3 ori în ultimele 24 de ore: confirmă adresa IP")

// StartView opens view-only access for a session at one address, at most
// three times a day per user.
func (s *Store) StartView(userID int64, sess, ip string, now, until time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM view_access WHERE started_at <= ?`, now.Add(-24*time.Hour).Unix()); err != nil {
		return err
	}
	err := affected(s.db.Exec(`INSERT INTO view_access(user_id, sess, ip, started_at, until)
		SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM view_access WHERE user_id=?) < 3`, userID, sess, ip, now.Unix(), until.Unix(), userID))
	if errors.Is(err, ErrNotFound) {
		return ErrViewLimit
	}
	return err
}

// ViewUntil is when the session's view-only access ends (zero: none).
func (s *Store) ViewUntil(sess, ip string, now time.Time) time.Time {
	var n int64
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(until),0) FROM view_access WHERE sess=? AND ip=? AND until>?`, sess, ip, now.Unix()).Scan(&n)
	return timeOrZero(n)
}
