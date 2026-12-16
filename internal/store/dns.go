package store

// SiteDNS is a site whose zone is served by this server's BIND.
type SiteDNS struct {
	SiteID int64
	Serial uint32
	Hash   string
}

// DNSRecord is a record the user added to a local zone (Name is full).
type DNSRecord struct {
	ID       int64
	SiteID   int64
	Name     string
	Type     string
	Content  string
	TTL      int
	Priority int
}

// LocalDNS returns the sites served by local DNS, keyed by site.
func (s *Store) LocalDNS() (map[int64]SiteDNS, error) {
	rows, err := s.db.Query(`SELECT site_id, serial, hash FROM site_dns`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]SiteDNS{}
	for rows.Next() {
		var d SiteDNS
		if err := rows.Scan(&d.SiteID, &d.Serial, &d.Hash); err != nil {
			return nil, err
		}
		out[d.SiteID] = d
	}
	return out, rows.Err()
}

// LocalDNSCount is the number of zones served locally.
func (s *Store) LocalDNSCount() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM site_dns`).Scan(&n)
	return n
}

// SetLocalDNS turns local DNS on or off for a site (off drops its records).
func (s *Store) SetLocalDNS(siteID int64, on bool) error {
	if on {
		_, err := s.db.Exec(`INSERT OR IGNORE INTO site_dns(site_id) VALUES(?)`, siteID)
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM dns_records WHERE site_id=?`, siteID); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM site_dns WHERE site_id=?`, siteID)
	return err
}

func (s *Store) SetDNSSerial(siteID int64, serial uint32, hash string) error {
	_, err := s.db.Exec(`UPDATE site_dns SET serial=?, hash=? WHERE site_id=?`, serial, hash, siteID)
	return err
}

func (s *Store) DNSRecords(siteID int64) ([]DNSRecord, error) {
	rows, err := s.db.Query(`SELECT id, site_id, name, type, content, ttl, priority FROM dns_records WHERE site_id=? ORDER BY name, type, id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSRecord
	for rows.Next() {
		var r DNSRecord
		if err := rows.Scan(&r.ID, &r.SiteID, &r.Name, &r.Type, &r.Content, &r.TTL, &r.Priority); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) AddDNSRecord(r *DNSRecord) error {
	res, err := s.db.Exec(`INSERT INTO dns_records(site_id, name, type, content, ttl, priority) VALUES(?,?,?,?,?,?)`,
		r.SiteID, r.Name, r.Type, r.Content, r.TTL, r.Priority)
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) DeleteDNSRecord(siteID, id int64) error {
	res, err := s.db.Exec(`DELETE FROM dns_records WHERE id=? AND site_id=?`, id, siteID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
