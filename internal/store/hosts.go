package store

import (
	"database/sql"
	"errors"
	"path"
	"strings"
	"time"
)

// SiteHost is one more domain of a site (a subdomain or another domain),
// served from its own directory public_html/<host>.
type SiteHost struct {
	ID        int64
	SiteID    int64
	Host      string
	SSL       bool
	CFZone    string // Cloudflare zone with its records ("" = not managed)
	CreatedAt time.Time
	Stopped   bool // it alone serves the suspended page (see Site.DomainOff)
	// RestartGen changes on every restart of this host alone.
	RestartGen int
	WebDir     string // see Site.WebDir
}

// DocRoot is the host's directory, relative to the site.
func (h SiteHost) DocRoot() string { return "public_html/" + h.Host }

// WebRoot is what the web server serves: DocRoot, or the part of it in WebDir.
func (h SiteHost) WebRoot() string { return path.Join(h.DocRoot(), h.WebDir) }

// WebRoot is SiteHost.WebRoot for the site's own domain.
func (s *Site) WebRoot() string { return path.Join(s.DocRoot(), s.WebDir) }

// SetWebDir records which part of a domain's directory is served (host 0 =
// the site's own domain).
func (s *Store) SetWebDir(siteID, hostID int64, dir string) error {
	q, args := `UPDATE site_hosts SET web_dir=? WHERE site_id=? AND id=?`, []any{dir, siteID, hostID}
	if hostID == 0 {
		q, args = `UPDATE sites SET web_dir=? WHERE id=?`, args[:2]
	}
	_, err := s.db.Exec(q, args...)
	return err
}

// DocRoot is the directory of the site's own domain, relative to the site:
// public_html/<domain>, or public_html itself for sites made before every
// domain had its own directory.
func (s *Site) DocRoot() string {
	if s.DomainDir {
		return "public_html/" + s.Domain
	}
	return "public_html"
}

const hostCols = `id, site_id, host, ssl, cf_zone, created_at, stopped, restart_gen, web_dir`

func scanHost(r scanner) (*SiteHost, error) {
	var h SiteHost
	var created int64
	if err := r.Scan(&h.ID, &h.SiteID, &h.Host, &h.SSL, &h.CFZone, &created, &h.Stopped, &h.RestartGen, &h.WebDir); err != nil {
		return nil, err
	}
	h.CreatedAt = time.Unix(created, 0)
	return &h, nil
}

func (s *Store) hosts(where string, args ...any) ([]SiteHost, error) {
	rows, err := s.db.Query(`SELECT `+hostCols+` FROM site_hosts `+where+` ORDER BY host`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteHost
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

// SiteHosts lists the other domains of a site.
func (s *Store) SiteHosts(siteID int64) ([]SiteHost, error) {
	return s.hosts(`WHERE site_id=?`, siteID)
}

// AllSiteHosts lists them for every site.
func (s *Store) AllSiteHosts() (map[int64][]SiteHost, error) {
	list, err := s.hosts(``)
	out := map[int64][]SiteHost{}
	for _, h := range list {
		out[h.SiteID] = append(out[h.SiteID], h)
	}
	return out, err
}

func (s *Store) SiteHost(id int64) (*SiteHost, error) {
	h, err := scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM site_hosts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return h, err
}

func (s *Store) AddSiteHost(h *SiteHost) error {
	res, err := s.db.Exec(`INSERT INTO site_hosts(site_id, host, created_at) VALUES(?,?,?)`, h.SiteID, h.Host, time.Now().Unix())
	if err != nil {
		return err
	}
	h.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) DeleteSiteHost(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM site_redirects WHERE host_id=?`, id); err != nil {
		return err // ids are used again
	}
	_, err := s.db.Exec(`DELETE FROM site_hosts WHERE id=?`, id)
	return err
}

// Stopped reports whether the site's own domain is stopped, alone or with the
// whole site.
func (s *Site) Stopped() bool { return s.Suspended || s.DomainOff }

// SetHostsStopped records which of a site's domains are stopped one by one:
// off holds host ids, 0 for the site's own domain.
func (s *Store) SetHostsStopped(siteID int64, off map[int64]bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE sites SET domain_off=? WHERE id=?`, off[0], siteID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE site_hosts SET stopped=0 WHERE site_id=?`, siteID); err != nil {
		return err
	}
	for id, on := range off {
		if !on {
			continue
		}
		if _, err := tx.Exec(`UPDATE site_hosts SET stopped=1 WHERE site_id=? AND id=?`, siteID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BumpHostRestart asks for fresh processes for one domain of a site (0 = its
// own domain).
func (s *Store) BumpHostRestart(siteID, hostID int64) error {
	q, args := `UPDATE site_hosts SET restart_gen=restart_gen+1 WHERE site_id=? AND id=?`, []any{siteID, hostID}
	if hostID == 0 {
		q, args = `UPDATE sites SET domain_gen=domain_gen+1 WHERE id=?`, args[:1]
	}
	_, err := s.db.Exec(q, args...)
	return err
}

func (s *Store) SetHostSSL(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE site_hosts SET ssl=? WHERE id=?`, on, id)
	return err
}

func (s *Store) SetHostZone(id int64, zone string) error {
	_, err := s.db.Exec(`UPDATE site_hosts SET cf_zone=? WHERE id=?`, zone, id)
	return err
}

// SetDomainDir changes only where the site's own domain is served from.
func (s *Store) SetDomainDir(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE sites SET domain_dir=? WHERE id=?`, on, id)
	return err
}

// MoveToDomainDir records that the files of the site's own domain are now in
// public_html/<domain>: the site, its Git target and the secrets in moved
// (paths relative to public_html) change together.
func (s *Store) MoveToDomainDir(site *Site, moved []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE sites SET domain_dir=1 WHERE id=?`, site.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE site_git SET target=? WHERE site_id=? AND target='public_html'`, "public_html/"+site.Domain, site.ID); err != nil {
		return err
	}
	for _, p := range moved {
		if _, err := tx.Exec(`UPDATE OR REPLACE site_secrets SET path=? WHERE site_id=? AND path=?`,
			site.Domain+"/"+strings.TrimPrefix(p, "/"), site.ID, p); err != nil {
			return err
		}
	}
	return tx.Commit()
}
