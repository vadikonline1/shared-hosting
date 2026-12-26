package store

import (
	"database/sql"
	"errors"
)

// SitePython is how a Python or Rust site (IsNative) runs. Its command, if
// any, and its environment variables are the site's Cmd and Env.
type SitePython struct {
	SiteID  int64
	Version string // "3.14"; "" for Rust
	Mode    string // pyapp.Mode…
	Target  string // module:object or the Rust program's name, "" = found in the code
	Workers int
	// PostInstall runs after the requirements are installed.
	PostInstall string
	// StaticDir and MediaDir (inside app/) are served by the web server at
	// /static/ and /media/; "" = by the application.
	StaticDir string
	MediaDir  string
	Stopped   bool
	// Setup changes when the requirements must be installed (the program
	// built) again.
	Setup int
}

const pythonCols = `site_id, version, mode, target, workers, post_install, static_dir, media_dir, stopped, setup`

func scanPython(r scanner) (*SitePython, error) {
	var p SitePython
	err := r.Scan(&p.SiteID, &p.Version, &p.Mode, &p.Target, &p.Workers, &p.PostInstall, &p.StaticDir, &p.MediaDir, &p.Stopped, &p.Setup)
	return &p, err
}

func (s *Store) SitePython(siteID int64) (*SitePython, error) {
	p, err := scanPython(s.db.QueryRow(`SELECT `+pythonCols+` FROM site_python WHERE site_id=?`, siteID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

// SitePythons lists the settings of all Python sites by site id.
func (s *Store) SitePythons() (map[int64]SitePython, error) {
	rows, err := s.db.Query(`SELECT ` + pythonCols + ` FROM site_python`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]SitePython{}
	for rows.Next() {
		p, err := scanPython(rows)
		if err != nil {
			return nil, err
		}
		out[p.SiteID] = *p
	}
	return out, rows.Err()
}

func (s *Store) SaveSitePython(p *SitePython) error {
	_, err := s.db.Exec(`INSERT INTO site_python(`+pythonCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(site_id) DO UPDATE SET version=excluded.version, mode=excluded.mode, target=excluded.target,
		workers=excluded.workers, post_install=excluded.post_install, static_dir=excluded.static_dir,
		media_dir=excluded.media_dir, stopped=excluded.stopped, setup=excluded.setup`,
		p.SiteID, p.Version, p.Mode, p.Target, p.Workers, p.PostInstall, p.StaticDir, p.MediaDir, p.Stopped, p.Setup)
	return err
}

// SetPythonStopped starts or stops the application (not the site).
func (s *Store) SetPythonStopped(siteID int64, on bool) error {
	return affected(s.db.Exec(`UPDATE site_python SET stopped=? WHERE site_id=?`, on, siteID))
}

// BumpPythonSetup makes the requirements be installed again.
func (s *Store) BumpPythonSetup(siteID int64) error {
	return affected(s.db.Exec(`UPDATE site_python SET setup=setup+1 WHERE site_id=?`, siteID))
}
