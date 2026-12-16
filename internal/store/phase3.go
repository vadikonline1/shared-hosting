package store

import (
	"database/sql"
	"errors"
	"time"
)

// --- cron ---

type CronJob struct {
	ID       int64
	SiteID   int64
	Schedule string
	Command  string
	Enabled  bool
}

func (s *Store) CreateCronJob(j *CronJob) error {
	res, err := s.db.Exec(`INSERT INTO cron_jobs(site_id, schedule, command, enabled) VALUES(?,?,?,?)`, j.SiteID, j.Schedule, j.Command, j.Enabled)
	if err != nil {
		return err
	}
	j.ID, _ = res.LastInsertId()
	return nil
}

// CronJobs lists jobs of one site, or of all sites when siteID is 0.
func (s *Store) CronJobs(siteID int64) ([]CronJob, error) {
	q, args := `SELECT id, site_id, schedule, command, enabled FROM cron_jobs ORDER BY id`, []any{}
	if siteID != 0 {
		q, args = `SELECT id, site_id, schedule, command, enabled FROM cron_jobs WHERE site_id=? ORDER BY id`, []any{siteID}
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CronJob
	for rows.Next() {
		var j CronJob
		if err := rows.Scan(&j.ID, &j.SiteID, &j.Schedule, &j.Command, &j.Enabled); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) SetCronEnabled(siteID, id int64, on bool) error {
	return affected(s.db.Exec(`UPDATE cron_jobs SET enabled=? WHERE id=? AND site_id=?`, on, id, siteID))
}

func (s *Store) DeleteCronJob(siteID, id int64) error {
	return affected(s.db.Exec(`DELETE FROM cron_jobs WHERE id=? AND site_id=?`, id, siteID))
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- SFTP ---

type SFTPUser struct {
	ID             int64
	SiteID         int64
	Username       string
	PasswordHash   string
	AuthorizedKeys string
	// Expires: temporary account, removed after this time (zero = never).
	Expires time.Time
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeOrZero(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

func (s *Store) CreateSFTPUser(u *SFTPUser) error {
	res, err := s.db.Exec(`INSERT INTO sftp_users(site_id, username, password_hash, authorized_keys, expires_at) VALUES(?,?,?,?,?)`,
		u.SiteID, u.Username, u.PasswordHash, u.AuthorizedKeys, unixOrZero(u.Expires))
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) SFTPUsers(siteID int64) ([]SFTPUser, error) {
	rows, err := s.db.Query(`SELECT id, site_id, username, password_hash, authorized_keys, expires_at FROM sftp_users WHERE site_id=? ORDER BY username`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SFTPUser
	for rows.Next() {
		var u SFTPUser
		var exp int64
		if err := rows.Scan(&u.ID, &u.SiteID, &u.Username, &u.PasswordHash, &u.AuthorizedKeys, &exp); err != nil {
			return nil, err
		}
		u.Expires = timeOrZero(exp)
		out = append(out, u)
	}
	return out, rows.Err()
}

// SFTPUserByName returns the account and its site's domain. Expired
// temporary accounts are not found.
func (s *Store) SFTPUserByName(name string) (*SFTPUser, string, error) {
	var u SFTPUser
	var domain string
	var exp int64
	err := s.db.QueryRow(`SELECT u.id, u.site_id, u.username, u.password_hash, u.authorized_keys, u.expires_at, s.domain
		FROM sftp_users u JOIN sites s ON s.id = u.site_id WHERE u.username=? AND (u.expires_at = 0 OR u.expires_at > ?)`, name, time.Now().Unix()).
		Scan(&u.ID, &u.SiteID, &u.Username, &u.PasswordHash, &u.AuthorizedKeys, &exp, &domain)
	u.Expires = timeOrZero(exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	return &u, domain, err
}

func (s *Store) UpdateSFTPUser(u *SFTPUser) error {
	return affected(s.db.Exec(`UPDATE sftp_users SET password_hash=?, authorized_keys=? WHERE id=? AND site_id=?`,
		u.PasswordHash, u.AuthorizedKeys, u.ID, u.SiteID))
}

// DeleteExpiredSFTPUsers removes the temporary accounts past their time.
func (s *Store) DeleteExpiredSFTPUsers(now time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM sftp_users WHERE expires_at > 0 AND expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) DeleteSFTPUser(siteID, id int64) error {
	return affected(s.db.Exec(`DELETE FROM sftp_users WHERE id=? AND site_id=?`, id, siteID))
}

// --- backups ---

type BackupTarget struct {
	ID          int64
	Name        string
	Kind        string // local, s3, gdrive
	Config      string // JSON, kind-specific
	Password    string // restic repository password
	KeepDaily   int
	KeepWeekly  int
	KeepMonthly int
	Enabled     bool
	Schedule    string // daily, odd, even, weekly
	KeepLast    int    // > 0: keep that many newest copies
}

const targetCols = `id, name, kind, config, password, keep_daily, keep_weekly, keep_monthly, enabled, schedule, keep_last`

func scanTarget(r scanner) (*BackupTarget, error) {
	var t BackupTarget
	err := r.Scan(&t.ID, &t.Name, &t.Kind, &t.Config, &t.Password, &t.KeepDaily, &t.KeepWeekly, &t.KeepMonthly, &t.Enabled, &t.Schedule, &t.KeepLast)
	return &t, err
}

func (s *Store) CreateBackupTarget(t *BackupTarget) error {
	res, err := s.db.Exec(`INSERT INTO backup_targets(name, kind, config, password, keep_daily, keep_weekly, keep_monthly, enabled, schedule, keep_last) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		t.Name, t.Kind, t.Config, t.Password, t.KeepDaily, t.KeepWeekly, t.KeepMonthly, t.Enabled, t.Schedule, t.KeepLast)
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) BackupTargets() ([]BackupTarget, error) {
	rows, err := s.db.Query(`SELECT ` + targetCols + ` FROM backup_targets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupTarget
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *Store) BackupTarget(id int64) (*BackupTarget, error) {
	t, err := scanTarget(s.db.QueryRow(`SELECT `+targetCols+` FROM backup_targets WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

func (s *Store) SetBackupTargetEnabled(id int64, on bool) error {
	return affected(s.db.Exec(`UPDATE backup_targets SET enabled=? WHERE id=?`, on, id))
}

func (s *Store) SetBackupTargetSchedule(id int64, schedule string, keep int) error {
	return affected(s.db.Exec(`UPDATE backup_targets SET schedule=?, keep_last=? WHERE id=?`, schedule, keep, id))
}

func (s *Store) DeleteBackupTarget(id int64) error {
	return affected(s.db.Exec(`DELETE FROM backup_targets WHERE id=?`, id))
}

type BackupRun struct {
	ID         int64
	TargetID   int64
	TargetName string
	Site       string
	StartedAt  time.Time
	FinishedAt time.Time
	OK         bool
	Message    string
}

func (s *Store) StartBackupRun(targetID int64, site string) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO backup_runs(target_id, site, started_at) VALUES(?,?,?)`, targetID, site, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) FinishBackupRun(id int64, ok bool, msg string) error {
	if len(msg) > 4000 {
		msg = msg[len(msg)-4000:]
	}
	_, err := s.db.Exec(`UPDATE backup_runs SET finished_at=?, ok=?, message=? WHERE id=?`, time.Now().Unix(), ok, msg, id)
	return err
}

// BackupRuns returns the latest runs, newest first.
func (s *Store) BackupRuns(limit int) ([]BackupRun, error) {
	rows, err := s.db.Query(`SELECT r.id, r.target_id, t.name, r.site, r.started_at, r.finished_at, r.ok, r.message
		FROM backup_runs r JOIN backup_targets t ON t.id = r.target_id ORDER BY r.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupRun
	for rows.Next() {
		var r BackupRun
		var st, fin int64
		if err := rows.Scan(&r.ID, &r.TargetID, &r.TargetName, &r.Site, &st, &fin, &r.OK, &r.Message); err != nil {
			return nil, err
		}
		r.StartedAt = time.Unix(st, 0)
		if fin > 0 {
			r.FinishedAt = time.Unix(fin, 0)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
