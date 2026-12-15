// Package store is the panel's own state, kept in SQLite inside the panel
// user's private data directory.
package store

import (
	"database/sql"
	"errors"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("nu există")

type Store struct{ db *sql.DB }

type Site struct {
	ID         int64
	Domain     string
	Slug       string
	Kind       string // "php" or "static"
	PHPVersion string
	PanelAlias bool // serve the panel at panel.<domain> and admin.<domain>
	SSL        bool
	CreatedAt  time.Time
}

type Database struct {
	ID     int64
	SiteID int64
	Name   string
	User   string
}

const schema = `
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY,
  domain TEXT NOT NULL UNIQUE,
  slug TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  php_version TEXT NOT NULL,
  panel_alias INTEGER NOT NULL DEFAULT 1,
  ssl INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS databases (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  name TEXT NOT NULL UNIQUE,
  user TEXT NOT NULL UNIQUE
);`

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// --- admins & sessions ---

func (s *Store) CreateAdmin(username, hash string) error {
	_, err := s.db.Exec(`INSERT INTO admins(username, password_hash) VALUES(?, ?)
		ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash`, username, hash)
	return err
}

func (s *Store) AdminByName(username string) (id int64, hash string, err error) {
	err = s.db.QueryRow(`SELECT id, password_hash FROM admins WHERE username=?`, username).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return
}

func (s *Store) CreateSession(tokenHash string, adminID int64, csrf string, exp time.Time) error {
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash, admin_id, csrf, expires_at) VALUES(?,?,?,?)`,
		tokenHash, adminID, csrf, exp.Unix())
	return err
}

func (s *Store) Session(tokenHash string) (adminID int64, csrf string, err error) {
	var exp int64
	err = s.db.QueryRow(`SELECT admin_id, csrf, expires_at FROM sessions WHERE token_hash=?`, tokenHash).Scan(&adminID, &csrf, &exp)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && time.Now().Unix() > exp) {
		return 0, "", ErrNotFound
	}
	return
}

func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash=? OR expires_at < ?`, tokenHash, time.Now().Unix())
	return err
}

// --- sites ---

func (s *Store) CreateSite(site *Site) error {
	res, err := s.db.Exec(`INSERT INTO sites(domain, slug, kind, php_version, panel_alias, ssl, created_at) VALUES(?,?,?,?,?,?,?)`,
		site.Domain, site.Slug, site.Kind, site.PHPVersion, site.PanelAlias, site.SSL, time.Now().Unix())
	if err != nil {
		return err
	}
	site.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) Sites() ([]Site, error) {
	rows, err := s.db.Query(`SELECT id, domain, slug, kind, php_version, panel_alias, ssl, created_at FROM sites ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var st Site
		var created int64
		if err := rows.Scan(&st.ID, &st.Domain, &st.Slug, &st.Kind, &st.PHPVersion, &st.PanelAlias, &st.SSL, &created); err != nil {
			return nil, err
		}
		st.CreatedAt = time.Unix(created, 0)
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) Site(id int64) (*Site, error) {
	var st Site
	var created int64
	err := s.db.QueryRow(`SELECT id, domain, slug, kind, php_version, panel_alias, ssl, created_at FROM sites WHERE id=?`, id).
		Scan(&st.ID, &st.Domain, &st.Slug, &st.Kind, &st.PHPVersion, &st.PanelAlias, &st.SSL, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	st.CreatedAt = time.Unix(created, 0)
	return &st, err
}

func (s *Store) SlugTaken(slug string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM sites WHERE slug=?`, slug).Scan(&n)
	return n > 0, err
}

func (s *Store) SetSiteSSL(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE sites SET ssl=? WHERE id=?`, on, id)
	return err
}

func (s *Store) DeleteSite(id int64) error {
	_, err := s.db.Exec(`DELETE FROM sites WHERE id=?`, id)
	return err
}

// --- databases ---

func (s *Store) CreateDatabase(d *Database) error {
	res, err := s.db.Exec(`INSERT INTO databases(site_id, name, user) VALUES(?,?,?)`, d.SiteID, d.Name, d.User)
	if err != nil {
		return err
	}
	d.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) Databases(siteID int64) ([]Database, error) {
	rows, err := s.db.Query(`SELECT id, site_id, name, user FROM databases WHERE site_id=? ORDER BY name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Database
	for rows.Next() {
		var d Database
		if err := rows.Scan(&d.ID, &d.SiteID, &d.Name, &d.User); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) Database(id int64) (*Database, error) {
	var d Database
	err := s.db.QueryRow(`SELECT id, site_id, name, user FROM databases WHERE id=?`, id).Scan(&d.ID, &d.SiteID, &d.Name, &d.User)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (s *Store) DeleteDatabase(id int64) error {
	_, err := s.db.Exec(`DELETE FROM databases WHERE id=?`, id)
	return err
}
