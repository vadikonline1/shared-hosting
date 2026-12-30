package store

import (
	"encoding/json"
	"time"
)

// AttackIP is an address that took part in an attack on a site.
type AttackIP struct {
	IP      string `json:"ip"`
	Hits    int    `json:"n"`
	Blocked bool   `json:"b,omitempty"`
}

// SiteAttack is an attack on one site, from its first sign until it stops.
type SiteAttack struct {
	ID, SiteID int64
	Started    time.Time
	Last       time.Time // the last sign of it
	Ended      time.Time // zero: still going on
	Big        bool      // many addresses, many requests or a flood
	Notified   int       // 0 nobody, 1 told as small, 2 told as big
	Hits       int       // hostile requests
	IPs        int       // different addresses
	Blocked    int       // of which blocked
	Peak       int       // most requests in a minute, when it was a flood
	PeakIPs    int       // visitors in that minute
	Kinds      map[string]int
	Top        []AttackIP // the most active addresses
	Samples    []string   // some of the requests
}

func (a SiteAttack) Active() bool { return a.Ended.IsZero() }

const attackCols = `id, site_id, started_at, last_at, ended_at, big, notified, hits, ips, blocked, peak, peak_ips, info`

type attackInfo struct {
	Kinds   map[string]int `json:"kinds"`
	Top     []AttackIP     `json:"top"`
	Samples []string       `json:"samples"`
}

func scanAttack(r scanner) (a SiteAttack, err error) {
	var started, last, ended int64
	var raw string
	err = r.Scan(&a.ID, &a.SiteID, &started, &last, &ended, &a.Big, &a.Notified, &a.Hits, &a.IPs, &a.Blocked, &a.Peak, &a.PeakIPs, &raw)
	a.Started, a.Last, a.Ended = time.Unix(started, 0), time.Unix(last, 0), timeOrZero(ended)
	var i attackInfo
	_ = json.Unmarshal([]byte(raw), &i)
	a.Kinds, a.Top, a.Samples = i.Kinds, i.Top, i.Samples
	return a, err
}

// SaveAttack adds an attack (ID 0) or updates it; ErrNotFound when its site
// was deleted meanwhile.
func (s *Store) SaveAttack(a *SiteAttack) error {
	raw, err := json.Marshal(attackInfo{a.Kinds, a.Top, a.Samples})
	if err != nil {
		return err
	}
	if a.ID != 0 {
		return affected(s.db.Exec(`UPDATE site_attacks SET last_at=?, ended_at=?, big=?, notified=?, hits=?, ips=?, blocked=?, peak=?, peak_ips=?, info=? WHERE id=?`,
			a.Last.Unix(), unixOrZero(a.Ended), a.Big, a.Notified, a.Hits, a.IPs, a.Blocked, a.Peak, a.PeakIPs, raw, a.ID))
	}
	res, err := s.db.Exec(`INSERT INTO site_attacks(site_id, started_at, last_at, ended_at, big, notified, hits, ips, blocked, peak, peak_ips, info) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.SiteID, a.Started.Unix(), a.Last.Unix(), unixOrZero(a.Ended), a.Big, a.Notified, a.Hits, a.IPs, a.Blocked, a.Peak, a.PeakIPs, raw)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) attacks(q string, args ...any) ([]SiteAttack, error) {
	rows, err := s.db.Query(`SELECT `+attackCols+` FROM site_attacks `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteAttack
	for rows.Next() {
		a, err := scanAttack(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Attacks lists the newest attacks on a site first (0 = every site).
func (s *Store) Attacks(siteID int64, limit int) ([]SiteAttack, error) {
	return s.attacks(`WHERE ?=0 OR site_id=? ORDER BY id DESC LIMIT ?`, siteID, siteID, limit)
}

// ActiveAttacks lists the attacks going on now.
func (s *Store) ActiveAttacks() ([]SiteAttack, error) {
	return s.attacks(`WHERE ended_at=0 ORDER BY id DESC`)
}

// PruneAttacks forgets the attacks that ended before a time.
func (s *Store) PruneAttacks(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM site_attacks WHERE ended_at>0 AND ended_at<?`, before.Unix())
	return err
}
