package store

import "time"

// WAFDay is a kind of attack on a site on one day.
type WAFDay struct {
	Day        int64
	Site, Kind string
}

// WAFCount counts what the web filter found, and how much of it it refused.
type WAFCount struct{ Hits, Blocked int }

// WAFSum is a kind of attack over several days.
type WAFSum struct {
	Kind string
	WAFCount
}

// WAFEvent is one request that the web filter found hostile.
type WAFEvent struct {
	ID                     int64
	At                     time.Time
	Site, IP, Method, Path string
	Kind, Rules            string
	Blocked                bool
}

// SetSiteWAF saves a site's web filter mode ("" = as the server).
func (s *Store) SetSiteWAF(id int64, mode string) error {
	return affected(s.db.Exec(`UPDATE sites SET waf=? WHERE id=?`, mode, id))
}

// SetSiteWAFSkip saves a site's exceptions.
func (s *Store) SetSiteWAFSkip(id int64, v string) error {
	return affected(s.db.Exec(`UPDATE sites SET waf_skip=? WHERE id=?`, v, id))
}

// AddWAF adds counts and events, keeps each site's last keep events and
// drops everything before old.
func (s *Store) AddWAF(days map[WAFDay]WAFCount, events []WAFEvent, old time.Time, keep int) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, c := range days {
		if _, err := tx.Exec(`INSERT INTO waf_days(day, site, kind, hits, blocked) VALUES(?,?,?,?,?)
			ON CONFLICT(day, site, kind) DO UPDATE SET hits=hits+excluded.hits, blocked=blocked+excluded.blocked`,
			k.Day, k.Site, k.Kind, c.Hits, c.Blocked); err != nil {
			return err
		}
	}
	sites := map[string]bool{}
	for _, e := range events {
		sites[e.Site] = true
		if _, err := tx.Exec(`INSERT INTO waf_events(at, site, ip, method, path, kind, rules, blocked) VALUES(?,?,?,?,?,?,?,?)`,
			e.At.Unix(), e.Site, e.IP, e.Method, e.Path, e.Kind, e.Rules, e.Blocked); err != nil {
			return err
		}
	}
	for site := range sites {
		if _, err := tx.Exec(`DELETE FROM waf_events WHERE site=? AND id<=(SELECT id FROM waf_events WHERE site=? ORDER BY id DESC LIMIT 1 OFFSET ?)`, site, site, keep); err != nil {
			return err
		}
	}
	for _, q := range []string{`DELETE FROM waf_days WHERE day<?`, `DELETE FROM waf_events WHERE at<?`} {
		if _, err := tx.Exec(q, old.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// WAFSums are the attacks found since a day; site "" = all.
func (s *Store) WAFSums(site string, since time.Time) ([]WAFSum, error) {
	rows, err := s.db.Query(`SELECT kind, SUM(hits), SUM(blocked) FROM waf_days WHERE day>=? AND (?='' OR site=?) GROUP BY kind ORDER BY SUM(hits) DESC, kind`,
		since.Unix(), site, site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WAFSum
	for rows.Next() {
		var w WAFSum
		if err := rows.Scan(&w.Kind, &w.Hits, &w.Blocked); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

const wafCols = `id, at, site, ip, method, path, kind, rules, blocked`

func scanWAF(r scanner) (WAFEvent, error) {
	var e WAFEvent
	var at int64
	err := r.Scan(&e.ID, &at, &e.Site, &e.IP, &e.Method, &e.Path, &e.Kind, &e.Rules, &e.Blocked)
	e.At = time.Unix(at, 0)
	return e, err
}

// WAFEvents are the last requests found hostile; site "" = all.
func (s *Store) WAFEvents(site string, limit int) ([]WAFEvent, error) {
	rows, err := s.db.Query(`SELECT `+wafCols+` FROM waf_events WHERE (?='' OR site=?) ORDER BY id DESC LIMIT ?`, site, site, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WAFEvent
	for rows.Next() {
		e, err := scanWAF(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// WAFEvent returns one event of a site.
func (s *Store) WAFEvent(site string, id int64) (WAFEvent, error) {
	return scanWAF(s.db.QueryRow(`SELECT `+wafCols+` FROM waf_events WHERE id=? AND site=?`, id, site))
}
