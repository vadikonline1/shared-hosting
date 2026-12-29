package store

import (
	"database/sql"
	"errors"
	"time"
)

// SiteHealth is the last check of a hosted domain, and how to check it.
type SiteHealth struct {
	Host      string
	SiteID    int64
	Off       bool
	Path      string
	State     string // "" = never checked
	Since     time.Time
	CheckedAt time.Time
	Fails     int
	Alerted   bool
	WasUp     bool
	Result    string // JSON
}

// HealthEvent: a domain went down or came back.
type HealthEvent struct {
	SiteID  int64
	Host    string
	At      time.Time
	Up      bool
	Message string
}

const healthCols = `host, site_id, off, path, state, since, checked_at, fails, alerted, was_up, result`

func scanHealth(r scanner) (h SiteHealth, err error) {
	var since, checked int64
	err = r.Scan(&h.Host, &h.SiteID, &h.Off, &h.Path, &h.State, &since, &checked, &h.Fails, &h.Alerted, &h.WasUp, &h.Result)
	h.Since, h.CheckedAt = time.Unix(since, 0), time.Unix(checked, 0)
	return h, err
}

// SitesHealth returns what is known about every domain, by host.
func (s *Store) SitesHealth() (map[string]SiteHealth, error) {
	rows, err := s.db.Query(`SELECT ` + healthCols + ` FROM site_health`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SiteHealth{}
	for rows.Next() {
		h, err := scanHealth(rows)
		if err != nil {
			return nil, err
		}
		out[h.Host] = h
	}
	return out, rows.Err()
}

// SiteHealth returns one domain's; a domain never checked has the defaults.
func (s *Store) SiteHealth(siteID int64, host string) (SiteHealth, error) {
	h, err := scanHealth(s.db.QueryRow(`SELECT `+healthCols+` FROM site_health WHERE host=? AND site_id=?`, host, siteID))
	if errors.Is(err, sql.ErrNoRows) {
		return SiteHealth{Host: host, SiteID: siteID, Path: "/"}, nil
	}
	return h, err
}

// SetHealthOptions saves how a domain is checked and forgets its last state,
// which belongs to the old options.
func (s *Store) SetHealthOptions(siteID int64, host, path string, off bool) error {
	_, err := s.db.Exec(`INSERT INTO site_health(host, site_id, path, off) VALUES(?,?,?,?)
		ON CONFLICT(host) DO UPDATE SET site_id=excluded.site_id, path=excluded.path, off=excluded.off,
		state='', since=0, checked_at=0, fails=0, alerted=0, result=''`, host, siteID, path, off)
	return err
}

// SaveHealthCheck records a check, unless the domain's options changed while
// it ran. It reports whether it was recorded.
func (s *Store) SaveHealthCheck(h SiteHealth) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO site_health(host, site_id, path, state, since, checked_at, fails, alerted, was_up, result) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(host) DO UPDATE SET state=excluded.state, since=excluded.since, checked_at=excluded.checked_at, fails=excluded.fails,
		alerted=excluded.alerted, was_up=excluded.was_up, result=excluded.result
		WHERE site_health.site_id=excluded.site_id AND site_health.path=excluded.path AND site_health.off=0`,
		h.Host, h.SiteID, h.Path, h.State, h.Since.Unix(), h.CheckedAt.Unix(), h.Fails, h.Alerted, h.WasUp, h.Result)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteHealth forgets a domain that is no longer hosted.
func (s *Store) DeleteHealth(host string) error {
	_, err := s.db.Exec(`DELETE FROM site_health WHERE host=?`, host)
	return err
}

// DownHosts counts the domains reported down.
func (s *Store) DownHosts() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM site_health WHERE alerted=1 AND off=0`).Scan(&n)
	return n
}

func (s *Store) AddHealthEvent(e HealthEvent) error {
	if _, err := s.db.Exec(`INSERT INTO health_events(site_id, host, at, up, message) VALUES(?,?,?,?,?)`, e.SiteID, e.Host, e.At.Unix(), e.Up, e.Message); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM health_events WHERE at < ?`, e.At.AddDate(0, 0, -90).Unix())
	return err
}

// HealthEvents lists the newest events first.
func (s *Store) HealthEvents(limit int) ([]HealthEvent, error) {
	rows, err := s.db.Query(`SELECT site_id, host, at, up, message FROM health_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HealthEvent
	for rows.Next() {
		var e HealthEvent
		var at int64
		if err := rows.Scan(&e.SiteID, &e.Host, &at, &e.Up, &e.Message); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}
