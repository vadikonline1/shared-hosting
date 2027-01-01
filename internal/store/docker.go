package store

import (
	"time"
)

// DomainDocker is how one domain of a site (HostID 0 = its own) runs the
// Docker project in its directory. The row stays when the domain goes back
// to being only a website: the settings and the containers' volumes do too.
type DomainDocker struct {
	SiteID, HostID int64
	// Mode: "docker" = the containers answer for the whole domain, "both" =
	// the website does, and the containers only under Path; "" = website.
	Mode string
	Path string // "/api/"
	Dir  string // the project, relative to the domain's directory ("" = all of it)
	// Service and Port are what the user chose ("" and 0 = found).
	Service   string
	Port      int
	Env       string // Dockerfile: KEY=VALUE lines
	MountPath string // Dockerfile: where the kept data directory is mounted
	HostPort  int    // on 127.0.0.1

	// What the last good start used. Live: the web server sends visitors
	// there; until the first good start the website answers.
	Live       bool
	Build      string // "compose" or "dockerfile"
	RunService string
	RunPort    int
	Private    string // lines: paths in Dir that the website must not serve
	Status     string // "ok", "building" or the last error
	At         time.Time
}

// Whole reports whether the containers answer for the whole domain now.
func (d *DomainDocker) Whole() bool { return d.Live && d.Mode == "docker" }

const dockerCols = `site_id, host_id, mode, path, dir, service, port, env, mount_path, host_port, live, build, run_service, run_port, private, status, at`

// DomainDockers lists the rows of a site (0 = of all sites).
func (s *Store) DomainDockers(siteID int64) ([]DomainDocker, error) {
	rows, err := s.db.Query(`SELECT `+dockerCols+` FROM site_docker WHERE ?1=0 OR site_id=?1 ORDER BY site_id, host_id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DomainDocker
	for rows.Next() {
		var d DomainDocker
		var at int64
		if err := rows.Scan(&d.SiteID, &d.HostID, &d.Mode, &d.Path, &d.Dir, &d.Service, &d.Port, &d.Env, &d.MountPath, &d.HostPort,
			&d.Live, &d.Build, &d.RunService, &d.RunPort, &d.Private, &d.Status, &at); err != nil {
			return nil, err
		}
		if at > 0 {
			d.At = time.Unix(at, 0)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DomainDocker(siteID, hostID int64) (*DomainDocker, error) {
	list, err := s.DomainDockers(siteID)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].HostID == hostID {
			return &list[i], nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) SaveDomainDocker(d *DomainDocker) error {
	var at int64
	if !d.At.IsZero() {
		at = d.At.Unix()
	}
	_, err := s.db.Exec(`INSERT OR REPLACE INTO site_docker(`+dockerCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.SiteID, d.HostID, d.Mode, d.Path, d.Dir, d.Service, d.Port, d.Env, d.MountPath, d.HostPort,
		d.Live, d.Build, d.RunService, d.RunPort, d.Private, d.Status, at)
	return err
}

func (s *Store) DeleteDomainDocker(siteID, hostID int64) error {
	_, err := s.db.Exec(`DELETE FROM site_docker WHERE site_id=? AND host_id=?`, siteID, hostID)
	return err
}
