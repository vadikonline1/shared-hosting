package store

import (
	"database/sql"
	"errors"
	"time"
)

// SiteGit is a site's Git deployment settings and last result.
type SiteGit struct {
	SiteID     int64
	URL        string
	Mode       string // branch, release
	Branch     string
	Variant    string // release archive or tag series, "" = source code
	Token      string
	Target     string // directory inside the site: public_html, app
	Keep       string // top-level names kept on deploy, space separated
	Interval   int    // minutes between checks, 0 = only manual/webhook
	HookSecret string
	LastRef    string
	LastSHA    string
	LastAt     time.Time
	LastStatus string
	CheckedAt  time.Time
}

const gitCols = `site_id, url, mode, branch, token, target, keep, interval_min, hook_secret, last_ref, last_sha, last_at, last_status, checked_at, variant`

func scanGit(r scanner) (*SiteGit, error) {
	var g SiteGit
	var last, checked int64
	err := r.Scan(&g.SiteID, &g.URL, &g.Mode, &g.Branch, &g.Token, &g.Target, &g.Keep, &g.Interval, &g.HookSecret,
		&g.LastRef, &g.LastSHA, &last, &g.LastStatus, &checked, &g.Variant)
	g.LastAt, g.CheckedAt = timeOrZero(last), timeOrZero(checked)
	return &g, err
}

func (s *Store) SiteGit(siteID int64) (*SiteGit, error) {
	g, err := scanGit(s.db.QueryRow(`SELECT `+gitCols+` FROM site_git WHERE site_id=?`, siteID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

func (s *Store) SiteGits() ([]SiteGit, error) {
	rows, err := s.db.Query(`SELECT ` + gitCols + ` FROM site_git`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteGit
	for rows.Next() {
		g, err := scanGit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

// SaveSiteGit stores the settings; the last-deploy fields are kept.
func (s *Store) SaveSiteGit(g *SiteGit) error {
	_, err := s.db.Exec(`INSERT INTO site_git(site_id, url, mode, branch, token, target, keep, interval_min, hook_secret, variant)
		VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(site_id) DO UPDATE SET url=excluded.url, mode=excluded.mode,
		branch=excluded.branch, token=excluded.token, target=excluded.target, keep=excluded.keep,
		interval_min=excluded.interval_min, hook_secret=excluded.hook_secret, variant=excluded.variant`,
		g.SiteID, g.URL, g.Mode, g.Branch, g.Token, g.Target, g.Keep, g.Interval, g.HookSecret, g.Variant)
	return err
}

// SiteHook returns the webhook token reserved for a site whose Git settings
// are not saved yet; the first call stores fresh.
func (s *Store) SiteHook(siteID int64, fresh string) (string, error) {
	if _, err := s.db.Exec(`INSERT INTO site_hook(site_id, secret) VALUES(?,?) ON CONFLICT(site_id) DO NOTHING`, siteID, fresh); err != nil {
		return "", err
	}
	var secret string
	err := s.db.QueryRow(`SELECT secret FROM site_hook WHERE site_id=?`, siteID).Scan(&secret)
	return secret, err
}

func (s *Store) SetGitResult(siteID int64, ref, sha, status string) error {
	_, err := s.db.Exec(`UPDATE site_git SET last_ref=?, last_sha=?, last_at=?, last_status=? WHERE site_id=?`,
		ref, sha, time.Now().Unix(), status, siteID)
	return err
}

func (s *Store) SetGitChecked(siteID int64, t time.Time) error {
	_, err := s.db.Exec(`UPDATE site_git SET checked_at=? WHERE site_id=?`, t.Unix(), siteID)
	return err
}

func (s *Store) DeleteSiteGit(siteID int64) error {
	_, err := s.db.Exec(`DELETE FROM site_git WHERE site_id=?`, siteID)
	return err
}
