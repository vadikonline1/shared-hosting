package store

import (
	"errors"
	"time"
)

// ErrExists is returned when a mailbox or alias name is already taken.
var ErrExists = errors.New("numele e deja folosit de o căsuță sau un alias")

type Mailbox struct {
	ID      int64
	SiteID  int64
	Local   string
	Hash    string
	QuotaMB int

	SendOnly bool
	Forward  string // comma separated addresses that incoming mail goes to
	KeepCopy bool   // it stays in the mailbox too
	Cc, Bcc  string // comma separated, get a copy of what the mailbox sends
}

const mailboxCols = `id, site_id, local, password_hash, quota_mb, send_only, forward, keep_copy, cc, bcc`

func (b *Mailbox) fields() []any {
	return []any{&b.ID, &b.SiteID, &b.Local, &b.Hash, &b.QuotaMB, &b.SendOnly, &b.Forward, &b.KeepCopy, &b.Cc, &b.Bcc}
}

type MailAlias struct {
	ID     int64
	SiteID int64
	Local  string
	Dest   string // comma separated addresses
}

func (s *Store) MailEnabled(siteID int64) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM mail_domains WHERE site_id=?`, siteID).Scan(&n)
	return n > 0
}

// MailDomainCount is how many sites have mail enabled.
func (s *Store) MailDomainCount() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM mail_domains`).Scan(&n)
	return n
}

// PostgresCount is the number of PostgreSQL databases.
func (s *Store) PostgresCount() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM databases WHERE engine='postgres'`).Scan(&n)
	return n
}

func (s *Store) EnableMail(siteID int64) error {
	_, err := s.db.Exec(`INSERT INTO mail_domains(site_id, created_at) VALUES(?, ?) ON CONFLICT DO NOTHING`, siteID, time.Now().Unix())
	return err
}

func (s *Store) DisableMail(siteID int64) error {
	_, err := s.db.Exec(`DELETE FROM mail_domains WHERE site_id=?`, siteID)
	return err
}

// MailSiteIDs lists the sites with mail enabled.
func (s *Store) MailSiteIDs() ([]int64, error) {
	rows, err := s.db.Query(`SELECT site_id FROM mail_domains ORDER BY site_id`)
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

func (s *Store) nameTaken(siteID int64, local string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM mailboxes WHERE site_id=? AND local=?) +
		(SELECT COUNT(*) FROM mail_aliases WHERE site_id=? AND local=?)`, siteID, local, siteID, local).Scan(&n)
	return n > 0
}

func (s *Store) CreateMailbox(b *Mailbox) error {
	if s.nameTaken(b.SiteID, b.Local) {
		return ErrExists
	}
	res, err := s.db.Exec(`INSERT INTO mailboxes(site_id, local, password_hash, quota_mb, send_only, forward, keep_copy, cc, bcc) VALUES(?,?,?,?,?,?,?,?,?)`,
		b.SiteID, b.Local, b.Hash, b.QuotaMB, b.SendOnly, b.Forward, b.KeepCopy, b.Cc, b.Bcc)
	if err != nil {
		return err
	}
	b.ID, _ = res.LastInsertId()
	return nil
}

// Mailboxes lists one site's mailboxes, or all when siteID is 0.
func (s *Store) Mailboxes(siteID int64) ([]Mailbox, error) {
	q, args := `SELECT `+mailboxCols+` FROM mailboxes ORDER BY site_id, local`, []any{}
	if siteID != 0 {
		q, args = `SELECT `+mailboxCols+` FROM mailboxes WHERE site_id=? ORDER BY local`, []any{siteID}
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mailbox
	for rows.Next() {
		var b Mailbox
		if err := rows.Scan(b.fields()...); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) Mailbox(siteID, id int64) (*Mailbox, error) {
	var b Mailbox
	err := s.db.QueryRow(`SELECT `+mailboxCols+` FROM mailboxes WHERE id=? AND site_id=?`, id, siteID).
		Scan(b.fields()...)
	if err != nil {
		return nil, ErrNotFound
	}
	return &b, nil
}

func (s *Store) UpdateMailbox(b *Mailbox) error {
	return affected(s.db.Exec(`UPDATE mailboxes SET password_hash=?, quota_mb=?, send_only=?, forward=?, keep_copy=?, cc=?, bcc=? WHERE id=? AND site_id=?`,
		b.Hash, b.QuotaMB, b.SendOnly, b.Forward, b.KeepCopy, b.Cc, b.Bcc, b.ID, b.SiteID))
}

func (s *Store) DeleteMailbox(siteID, id int64) error {
	return affected(s.db.Exec(`DELETE FROM mailboxes WHERE id=? AND site_id=?`, id, siteID))
}

func (s *Store) CreateMailAlias(a *MailAlias) error {
	if s.nameTaken(a.SiteID, a.Local) {
		return ErrExists
	}
	res, err := s.db.Exec(`INSERT INTO mail_aliases(site_id, local, dest) VALUES(?,?,?)`, a.SiteID, a.Local, a.Dest)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	return nil
}

// MailAliases lists one site's aliases, or all when siteID is 0.
func (s *Store) MailAliases(siteID int64) ([]MailAlias, error) {
	q, args := `SELECT id, site_id, local, dest FROM mail_aliases ORDER BY site_id, local`, []any{}
	if siteID != 0 {
		q, args = `SELECT id, site_id, local, dest FROM mail_aliases WHERE site_id=? ORDER BY local`, []any{siteID}
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MailAlias
	for rows.Next() {
		var a MailAlias
		if err := rows.Scan(&a.ID, &a.SiteID, &a.Local, &a.Dest); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpdateMailAlias(a *MailAlias) error {
	return affected(s.db.Exec(`UPDATE mail_aliases SET dest=? WHERE id=? AND site_id=?`, a.Dest, a.ID, a.SiteID))
}

func (s *Store) DeleteMailAlias(siteID, id int64) error {
	return affected(s.db.Exec(`DELETE FROM mail_aliases WHERE id=? AND site_id=?`, id, siteID))
}
