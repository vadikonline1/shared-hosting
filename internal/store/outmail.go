package store

import (
	"database/sql"
	"errors"
	"time"
)

// OutPolicy limits the mail a site's own code sends (PHP mail(), cron).
// For the numbers, -1 means the server default and 0 means no limit.
type OutPolicy struct {
	SiteID   int64
	PerHour  int
	PerDay   int
	MaxRcpt  int // recipients in one message
	TransDay int // per day for transactional senders
	// TransSenders: addresses whose clean mail (invoices, bookings) counts
	// against TransDay instead of the normal limits, comma separated.
	TransSenders string
	Gen          int
}

// DefaultOutPolicy is a site without its own settings.
func DefaultOutPolicy(siteID int64) OutPolicy {
	return OutPolicy{SiteID: siteID, PerHour: -1, PerDay: -1, MaxRcpt: -1, TransDay: -1}
}

func (s *Store) OutPolicy(siteID int64) OutPolicy {
	p := DefaultOutPolicy(siteID)
	_ = s.db.QueryRow(`SELECT per_hour, per_day, max_rcpt, trans_day, trans_senders, gen FROM site_outmail WHERE site_id=?`, siteID).
		Scan(&p.PerHour, &p.PerDay, &p.MaxRcpt, &p.TransDay, &p.TransSenders, &p.Gen)
	return p
}

// OutPolicies returns the sites that have their own settings.
func (s *Store) OutPolicies() (map[int64]OutPolicy, error) {
	rows, err := s.db.Query(`SELECT site_id, per_hour, per_day, max_rcpt, trans_day, trans_senders, gen FROM site_outmail`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]OutPolicy{}
	for rows.Next() {
		var p OutPolicy
		if err := rows.Scan(&p.SiteID, &p.PerHour, &p.PerDay, &p.MaxRcpt, &p.TransDay, &p.TransSenders, &p.Gen); err != nil {
			return nil, err
		}
		out[p.SiteID] = p
	}
	return out, rows.Err()
}

// SetOutPolicy saves the limits (the counter generation is kept).
func (s *Store) SetOutPolicy(p OutPolicy) error {
	_, err := s.db.Exec(`INSERT INTO site_outmail(site_id, per_hour, per_day, max_rcpt, trans_day, trans_senders) VALUES(?,?,?,?,?,?)
		ON CONFLICT(site_id) DO UPDATE SET per_hour=excluded.per_hour, per_day=excluded.per_day, max_rcpt=excluded.max_rcpt,
		trans_day=excluded.trans_day, trans_senders=excluded.trans_senders`,
		p.SiteID, p.PerHour, p.PerDay, p.MaxRcpt, p.TransDay, p.TransSenders)
	return err
}

// BumpOutGen starts new rate counters for a site (after a release, so the
// mail sent before does not count again).
func (s *Store) BumpOutGen(siteID int64) error {
	_, err := s.db.Exec(`INSERT INTO site_outmail(site_id, gen) VALUES(?, 1)
		ON CONFLICT(site_id) DO UPDATE SET gen=gen+1`, siteID)
	return err
}

// Quarantine is a site stopped because of the mail it sent.
type Quarantine struct {
	ID           int64
	SiteID       int64
	Domain       string
	Reason       string
	Details      string
	Scan         string
	WasSuspended bool
	CreatedAt    time.Time
	ReleasedAt   time.Time
	ReleasedBy   string
	ReleaseNote  string
}

func (q Quarantine) Active() bool { return q.ReleasedAt.IsZero() }

// ErrQuarantined is returned when a site is already in quarantine.
var ErrQuarantined = errors.New("site-ul e deja în carantină")

// AddQuarantine records a new quarantine unless the site has one open.
func (s *Store) AddQuarantine(siteID int64, reason, details string, wasSuspended bool) (int64, error) {
	if _, err := s.ActiveQuarantine(siteID); err == nil {
		return 0, ErrQuarantined
	}
	res, err := s.db.Exec(`INSERT INTO mail_quarantine(site_id, reason, details, was_suspended, created_at) VALUES(?,?,?,?,?)`,
		siteID, reason, details, b2i(wasSuspended), time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) SetQuarantineScan(id int64, scan string) error {
	_, err := s.db.Exec(`UPDATE mail_quarantine SET scan=? WHERE id=?`, scan, id)
	return err
}

// ReleaseQuarantine closes a quarantine.
func (s *Store) ReleaseQuarantine(id int64, by, note string) error {
	res, err := s.db.Exec(`UPDATE mail_quarantine SET released_at=?, released_by=?, release_note=? WHERE id=? AND released_at=0`,
		time.Now().Unix(), by, note, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const quarantineCols = `q.id, q.site_id, s.domain, q.reason, q.details, q.scan, q.was_suspended, q.created_at, q.released_at, q.released_by, q.release_note`

func scanQuarantine(sc interface{ Scan(...any) error }) (Quarantine, error) {
	var q Quarantine
	var was int
	var created, released int64
	if err := sc.Scan(&q.ID, &q.SiteID, &q.Domain, &q.Reason, &q.Details, &q.Scan, &was, &created, &released, &q.ReleasedBy, &q.ReleaseNote); err != nil {
		return q, err
	}
	q.WasSuspended = was != 0
	q.CreatedAt = time.Unix(created, 0)
	if released > 0 {
		q.ReleasedAt = time.Unix(released, 0)
	}
	return q, nil
}

func (s *Store) Quarantine(id int64) (Quarantine, error) {
	q, err := scanQuarantine(s.db.QueryRow(`SELECT `+quarantineCols+` FROM mail_quarantine q JOIN sites s ON s.id=q.site_id WHERE q.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return q, ErrNotFound
	}
	return q, err
}

// ActiveQuarantine is the open quarantine of a site (ErrNotFound if none).
func (s *Store) ActiveQuarantine(siteID int64) (Quarantine, error) {
	q, err := scanQuarantine(s.db.QueryRow(`SELECT `+quarantineCols+` FROM mail_quarantine q JOIN sites s ON s.id=q.site_id
		WHERE q.site_id=? AND q.released_at=0 ORDER BY q.id DESC LIMIT 1`, siteID))
	if errors.Is(err, sql.ErrNoRows) {
		return q, ErrNotFound
	}
	return q, err
}

// Quarantines lists the open ones first, then the last released ones.
func (s *Store) Quarantines(limit int) ([]Quarantine, error) {
	rows, err := s.db.Query(`SELECT `+quarantineCols+` FROM mail_quarantine q JOIN sites s ON s.id=q.site_id
		ORDER BY (q.released_at=0) DESC, q.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Quarantine
	for rows.Next() {
		q, err := scanQuarantine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// QuarantinedSites returns the ids of the sites in quarantine now.
func (s *Store) QuarantinedSites() (map[int64]bool, error) {
	rows, err := s.db.Query(`SELECT DISTINCT site_id FROM mail_quarantine WHERE released_at=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
