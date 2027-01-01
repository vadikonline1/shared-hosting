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
	Proxied  bool // in Cloudflare
	// UpdatedAt (Unix) is when it was last changed, here or in Cloudflare.
	UpdatedAt int64
}

// DNSLink ties a record of the panel to its copy in Cloudflare, with what
// both looked like after the last sync: the side that differs is the one
// that changed. Key is "rec:<id>" or, for a record the panel makes itself,
// "auto:<kind> <name>".
type DNSLink struct {
	Key, Zone, CFID string
	Here, There     string // JSON
	Modified        int64  // Cloudflare's modification time (Unix ms)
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

// SetLocalDNS turns local DNS on or off for a site. Off drops its records,
// unless keep (they are in Cloudflare too).
func (s *Store) SetLocalDNS(siteID int64, on, keep bool) error {
	if on {
		_, err := s.db.Exec(`INSERT OR IGNORE INTO site_dns(site_id) VALUES(?)`, siteID)
		return err
	}
	if !keep {
		if _, err := s.db.Exec(`DELETE FROM dns_records WHERE site_id=?`, siteID); err != nil {
			return err
		}
		if _, err := s.db.Exec(`DELETE FROM dns_released WHERE site_id=?`, siteID); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`DELETE FROM site_dns WHERE site_id=?`, siteID)
	return err
}

func (s *Store) SetDNSSerial(siteID int64, serial uint32, hash string) error {
	_, err := s.db.Exec(`UPDATE site_dns SET serial=?, hash=? WHERE site_id=?`, serial, hash, siteID)
	return err
}

func (s *Store) DNSRecords(siteID int64) ([]DNSRecord, error) {
	rows, err := s.db.Query(`SELECT id, site_id, name, type, content, ttl, priority, proxied, updated_at FROM dns_records WHERE site_id=? ORDER BY name, type, id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSRecord
	for rows.Next() {
		var r DNSRecord
		if err := rows.Scan(&r.ID, &r.SiteID, &r.Name, &r.Type, &r.Content, &r.TTL, &r.Priority, &r.Proxied, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) AddDNSRecord(r *DNSRecord) error {
	res, err := s.db.Exec(`INSERT INTO dns_records(site_id, name, type, content, ttl, priority, proxied, updated_at) VALUES(?,?,?,?,?,?,?,?)`,
		r.SiteID, r.Name, r.Type, r.Content, r.TTL, r.Priority, r.Proxied, r.UpdatedAt)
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

func (s *Store) UpdateDNSRecord(r *DNSRecord) error {
	res, err := s.db.Exec(`UPDATE dns_records SET name=?, type=?, content=?, ttl=?, priority=?, proxied=?, updated_at=? WHERE id=? AND site_id=?`,
		r.Name, r.Type, r.Content, r.TTL, r.Priority, r.Proxied, r.UpdatedAt, r.ID, r.SiteID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DNSLinks returns a site's links to Cloudflare records, by key.
func (s *Store) DNSLinks(siteID int64) (map[string]DNSLink, error) {
	rows, err := s.db.Query(`SELECT key, zone, cf_id, here, there, modified FROM dns_links WHERE site_id=?`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]DNSLink{}
	for rows.Next() {
		var l DNSLink
		if err := rows.Scan(&l.Key, &l.Zone, &l.CFID, &l.Here, &l.There, &l.Modified); err != nil {
			return nil, err
		}
		out[l.Key] = l
	}
	return out, rows.Err()
}

func (s *Store) SetDNSLink(siteID int64, l DNSLink) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO dns_links(site_id, key, zone, cf_id, here, there, modified) VALUES(?,?,?,?,?,?,?)`,
		siteID, l.Key, l.Zone, l.CFID, l.Here, l.There, l.Modified)
	return err
}

func (s *Store) DeleteDNSLink(siteID int64, key string) error {
	_, err := s.db.Exec(`DELETE FROM dns_links WHERE site_id=? AND key=?`, siteID, key)
	return err
}

// ReleasedDNS are the automatic records of a site that the panel no longer
// makes, because they were changed here or changed or deleted in Cloudflare.
func (s *Store) ReleasedDNS(siteID int64) (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT key FROM dns_released WHERE site_id=?`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, rows.Err()
}

func (s *Store) SetReleasedDNS(siteID int64, key string, on bool) error {
	q := `DELETE FROM dns_released WHERE site_id=? AND key=?`
	if on {
		q = `INSERT OR IGNORE INTO dns_released(site_id, key) VALUES(?,?)`
	}
	_, err := s.db.Exec(q, siteID, key)
	return err
}
