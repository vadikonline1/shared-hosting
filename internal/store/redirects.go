package store

// Redirect sends the visitors of one domain of a site to another address.
type Redirect struct {
	Target   string // "" = none
	Code     int    // 301 (permanent) or 302
	KeepPath bool   // the visitor's path and query are added to Target
}

// Redirects lists them by site, then by host (0 = the site's own domain).
func (s *Store) Redirects() (map[int64]map[int64]Redirect, error) {
	rows, err := s.db.Query(`SELECT site_id, host_id, target, code, keep_path FROM site_redirects`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[int64]Redirect{}
	for rows.Next() {
		var site, host int64
		var r Redirect
		if err := rows.Scan(&site, &host, &r.Target, &r.Code, &r.KeepPath); err != nil {
			return nil, err
		}
		if out[site] == nil {
			out[site] = map[int64]Redirect{}
		}
		out[site][host] = r
	}
	return out, rows.Err()
}

// SetRedirect saves the redirect of a domain; one without Target removes it.
func (s *Store) SetRedirect(siteID, hostID int64, r Redirect) error {
	if r.Target == "" {
		_, err := s.db.Exec(`DELETE FROM site_redirects WHERE site_id=? AND host_id=?`, siteID, hostID)
		return err
	}
	_, err := s.db.Exec(`INSERT OR REPLACE INTO site_redirects(site_id, host_id, target, code, keep_path) VALUES(?,?,?,?,?)`,
		siteID, hostID, r.Target, r.Code, r.KeepPath)
	return err
}
