package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// VulnScan is the last vulnerability scan of a site.
type VulnScan struct {
	SiteID     int64
	At         time.Time
	Report     string // JSON of vulnscan.Report
	Notified   map[string]bool
	NotifiedAt time.Time
}

// VulnScans returns every site's last scan, by site.
func (s *Store) VulnScans() (map[int64]VulnScan, error) {
	rows, err := s.db.Query(`SELECT site_id, at, report, notified, notified_at FROM vuln_scans`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]VulnScan{}
	for rows.Next() {
		v := VulnScan{Notified: map[string]bool{}}
		var at, nat int64
		var keys string
		if err := rows.Scan(&v.SiteID, &at, &v.Report, &keys, &nat); err != nil {
			return nil, err
		}
		v.At, v.NotifiedAt = time.Unix(at, 0), time.Unix(nat, 0)
		for _, k := range strings.Split(keys, "\n") {
			if k != "" {
				v.Notified[k] = true
			}
		}
		out[v.SiteID] = v
	}
	return out, rows.Err()
}

func (s *Store) SaveVulnScan(siteID int64, report string, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO vuln_scans(site_id, at, report) VALUES(?,?,?)
		ON CONFLICT(site_id) DO UPDATE SET at=excluded.at, report=excluded.report`, siteID, at.Unix(), report)
	return err
}

// SetVulnNotified records which vulnerabilities people were told about.
func (s *Store) SetVulnNotified(siteID int64, keys []string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE vuln_scans SET notified=?, notified_at=? WHERE site_id=?`, strings.Join(keys, "\n"), at.Unix(), siteID)
	return err
}

// VulnBlock is a site paused until its vulnerability is fixed.
type VulnBlock struct {
	ID, SiteID   int64
	Reason       string
	WasSuspended bool // somebody had stopped the site before
	CreatedAt    time.Time
	ReleasedAt   time.Time
	ReleasedBy   string
	Note         string
	// OpenUntil: until then the site is only guarded (package gate, with the
	// secret GateKey) so that it can be updated; then it is stopped. Zero =
	// it was never open.
	OpenUntil time.Time
	GateKey   string
}

// Open reports whether people still get in.
func (b VulnBlock) Open() bool { return b.GateKey != "" && b.ReleasedAt.IsZero() }

const vulnBlockCols = `id, site_id, reason, was_suspended, created_at, released_at, released_by, note, open_until, gate_key`

func scanVulnBlock(r scanner) (b VulnBlock, err error) {
	var at, rel, open int64
	err = r.Scan(&b.ID, &b.SiteID, &b.Reason, &b.WasSuspended, &at, &rel, &b.ReleasedBy, &b.Note, &open, &b.GateKey)
	if open > 0 {
		b.OpenUntil = time.Unix(open, 0)
	}
	b.CreatedAt = time.Unix(at, 0)
	if rel > 0 {
		b.ReleasedAt = time.Unix(rel, 0)
	}
	return b, err
}

// AddVulnBlock records a pause; the caller checked that none is open.
func (s *Store) AddVulnBlock(siteID int64, reason string, wasSuspended bool) error {
	_, err := s.db.Exec(`INSERT INTO vuln_blocks(site_id, reason, was_suspended, created_at) VALUES(?,?,?,?)`, siteID, reason, wasSuspended, time.Now().Unix())
	return err
}

// ActiveVulnBlock is the open pause of a site (ErrNotFound if none).
func (s *Store) ActiveVulnBlock(siteID int64) (VulnBlock, error) {
	b, err := scanVulnBlock(s.db.QueryRow(`SELECT `+vulnBlockCols+` FROM vuln_blocks WHERE site_id=? AND released_at=0`, siteID))
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, err
}

// VulnBlocks lists the newest pauses first.
func (s *Store) VulnBlocks(limit int) ([]VulnBlock, error) {
	return s.vulnBlocks(`ORDER BY released_at=0 DESC, id DESC LIMIT ?`, limit)
}

// ActiveVulnBlocks are the sites blocked now, OpenVulnBlocks those of them
// that people can still open.
func (s *Store) ActiveVulnBlocks() ([]VulnBlock, error) {
	return s.vulnBlocks(`WHERE released_at=0 ORDER BY id`)
}

func (s *Store) OpenVulnBlocks() ([]VulnBlock, error) {
	return s.vulnBlocks(`WHERE released_at=0 AND gate_key<>'' ORDER BY id`)
}

func (s *Store) vulnBlocks(rest string, args ...any) ([]VulnBlock, error) {
	rows, err := s.db.Query(`SELECT `+vulnBlockCols+` FROM vuln_blocks `+rest, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VulnBlock
	for rows.Next() {
		b, err := scanVulnBlock(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// SetVulnBlockOpen opens a blocked site to people until a time.
func (s *Store) SetVulnBlockOpen(id int64, until time.Time, key string) error {
	return affected(s.db.Exec(`UPDATE vuln_blocks SET open_until=?, gate_key=? WHERE id=? AND released_at=0`, until.Unix(), key, id))
}

// CloseVulnBlock ends that; wasSuspended is whether somebody stopped the site
// meanwhile.
func (s *Store) CloseVulnBlock(id int64, wasSuspended bool) error {
	return affected(s.db.Exec(`UPDATE vuln_blocks SET gate_key='', was_suspended=? WHERE id=?`, wasSuspended, id))
}

func (s *Store) ReleaseVulnBlock(id int64, by, note string) error {
	return affected(s.db.Exec(`UPDATE vuln_blocks SET released_at=?, released_by=?, note=? WHERE id=? AND released_at=0`, time.Now().Unix(), by, note, id))
}

// VulnBlockCount counts the sites paused now.
func (s *Store) VulnBlockCount() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vuln_blocks WHERE released_at=0`).Scan(&n)
	return n
}

// VulnAccept is a vulnerability whose risk an admin took on.
type VulnAccept struct {
	SiteID          int64
	Component, Vuln string
	By, Note        string
	At              time.Time
}

func (s *Store) AcceptVuln(a VulnAccept) error {
	_, err := s.db.Exec(`INSERT INTO vuln_accepted(site_id, component, vuln, by, note, at) VALUES(?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET by=excluded.by, note=excluded.note, at=excluded.at`, a.SiteID, a.Component, a.Vuln, a.By, a.Note, time.Now().Unix())
	return err
}

// UnacceptVulns makes a component's accepted vulnerabilities count again.
func (s *Store) UnacceptVulns(siteID int64, component string) error {
	_, err := s.db.Exec(`DELETE FROM vuln_accepted WHERE site_id=? AND component=?`, siteID, component)
	return err
}

func (s *Store) AcceptedVulns() ([]VulnAccept, error) {
	rows, err := s.db.Query(`SELECT site_id, component, vuln, by, note, at FROM vuln_accepted`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VulnAccept
	for rows.Next() {
		var a VulnAccept
		var at int64
		if err := rows.Scan(&a.SiteID, &a.Component, &a.Vuln, &a.By, &a.Note, &at); err != nil {
			return nil, err
		}
		a.At = time.Unix(at, 0)
		out = append(out, a)
	}
	return out, rows.Err()
}
