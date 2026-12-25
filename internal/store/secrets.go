package store

import "time"

// SiteSecret is a file the panel took out of a site's public_html, or
// (Public) one the user put back and that must stay there.
type SiteSecret struct {
	SiteID int64
	Path   string // relative to public_html
	Reason string
	At     time.Time
	Public bool
}

// SiteSecrets lists a site's secrets, newest first.
func (s *Store) SiteSecrets(siteID int64) ([]SiteSecret, error) {
	rows, err := s.db.Query(`SELECT site_id, path, reason, at, public FROM site_secrets WHERE site_id=? ORDER BY at DESC, path`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteSecret
	for rows.Next() {
		var x SiteSecret
		var at int64
		if err := rows.Scan(&x.SiteID, &x.Path, &x.Reason, &at, &x.Public); err != nil {
			return nil, err
		}
		x.At = time.Unix(at, 0)
		out = append(out, x)
	}
	return out, rows.Err()
}

// SaveSiteSecret records a moved file, replacing what was known of its path.
func (s *Store) SaveSiteSecret(x SiteSecret) error {
	_, err := s.db.Exec(`INSERT INTO site_secrets(site_id, path, reason, at, public) VALUES(?,?,?,?,?)
		ON CONFLICT(site_id, path) DO UPDATE SET reason=excluded.reason, at=excluded.at, public=excluded.public`,
		x.SiteID, x.Path, x.Reason, x.At.Unix(), x.Public)
	return err
}

func (s *Store) DeleteSiteSecret(siteID int64, path string) error {
	_, err := s.db.Exec(`DELETE FROM site_secrets WHERE site_id=? AND path=?`, siteID, path)
	return err
}

// SetSecretsManual turns the automatic moving of a site's secrets off or on.
func (s *Store) SetSecretsManual(siteID int64, manual bool) error {
	return affected(s.db.Exec(`UPDATE sites SET secrets_manual=? WHERE id=?`, manual, siteID))
}
