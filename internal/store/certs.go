package store

import "time"

// CertNotice is what the admin was told about a certificate: the smallest
// number of days left already notified. A new expiry date starts over.
type CertNotice struct {
	Key      string
	NotAfter time.Time
	Level    int // -1 = nothing yet
	Muted    bool
}

// CertNotices returns them by key.
func (s *Store) CertNotices() (map[string]CertNotice, error) {
	rows, err := s.db.Query(`SELECT key, not_after, level, muted FROM cert_notices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CertNotice{}
	for rows.Next() {
		var n CertNotice
		var at int64
		if err := rows.Scan(&n.Key, &at, &n.Level, &n.Muted); err != nil {
			return nil, err
		}
		n.NotAfter = time.Unix(at, 0)
		out[n.Key] = n
	}
	return out, rows.Err()
}

// SaveCertNotice records a notification; it leaves muted alone.
func (s *Store) SaveCertNotice(n CertNotice) error {
	_, err := s.db.Exec(`INSERT INTO cert_notices(key, not_after, level) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET not_after=excluded.not_after, level=excluded.level`, n.Key, n.NotAfter.Unix(), n.Level)
	return err
}

// MuteCert turns the notifications about a certificate off or on.
func (s *Store) MuteCert(key string, muted bool) error {
	_, err := s.db.Exec(`INSERT INTO cert_notices(key, muted) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET muted=excluded.muted`, key, muted)
	return err
}

// DeleteCertNotice forgets a certificate that is gone.
func (s *Store) DeleteCertNotice(key string) error {
	_, err := s.db.Exec(`DELETE FROM cert_notices WHERE key=?`, key)
	return err
}
