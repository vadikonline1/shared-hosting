package store

import (
	"database/sql"
	"errors"
	"time"
)

// IPBan blocks an address from logging in (panel, SFTP). Until zero means
// permanent. Firewall bans also drop all its traffic (package shield).
type IPBan struct {
	IP       string    // address, "/64" for IPv6 attackers, or a network
	Until    time.Time // zero = permanent
	Reason   string
	Created  time.Time
	Firewall bool
	Rule     string // what caught it (shield rule key, "login", "manual")
	Level    int    // step of the ladder, 0 = none
	Proxied  bool   // came through Cloudflare: refused by OpenLiteSpeed
}

func (b IPBan) Permanent() bool { return b.Until.IsZero() }

func (s *Store) AddAuthFailure(ip, service string, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO auth_failures(ip, service, at) VALUES(?,?,?)`, ip, service, at.Unix())
	return err
}

func (s *Store) CountAuthFailures(ip string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM auth_failures WHERE ip=? AND at>=?`, ip, since.Unix()).Scan(&n)
	return n, err
}

func (s *Store) ClearAuthFailures(ip string) error {
	_, err := s.db.Exec(`DELETE FROM auth_failures WHERE ip=?`, ip)
	return err
}

func (s *Store) PruneAuthFailures(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM auth_failures WHERE at<?`, before.Unix())
	return err
}

// BanIP adds or extends a ban. A permanent ban is never shortened.
func (s *Store) BanIP(ip string, until time.Time, reason string) error {
	u := int64(0)
	if !until.IsZero() {
		u = until.Unix()
	}
	_, err := s.db.Exec(`INSERT INTO ip_bans(ip, until, reason, created_at, rule, fw) VALUES(?1,?2,?3,?4,'login',?2 = 0)
		ON CONFLICT(ip) DO UPDATE SET
		  fw = MAX(ip_bans.fw, excluded.until = 0),
		  until = CASE WHEN ip_bans.until = 0 THEN 0 WHEN excluded.until = 0 THEN 0 ELSE MAX(ip_bans.until, excluded.until) END,
		  reason = CASE WHEN ip_bans.until = 0 THEN ip_bans.reason ELSE excluded.reason END`,
		ip, u, reason, time.Now().Unix())
	return err
}

// IPBanOf returns the ban of ip, or nil.
func (s *Store) IPBanOf(ip string) (*IPBan, error) {
	var b IPBan
	var until, created int64
	err := s.db.QueryRow(`SELECT ip, until, reason, created_at, fw, rule, level, proxied FROM ip_bans WHERE ip=?`, ip).
		Scan(&b.IP, &until, &b.Reason, &created, &b.Firewall, &b.Rule, &b.Level, &b.Proxied)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if until != 0 {
		b.Until = time.Unix(until, 0)
	}
	b.Created = time.Unix(created, 0)
	return &b, nil
}

func (s *Store) UnbanIP(ip string) error {
	_, err := s.db.Exec(`DELETE FROM ip_bans WHERE ip=?`, ip)
	if err == nil {
		_, err = s.db.Exec(`DELETE FROM ip_offenders WHERE ip=?`, ip)
	}
	if err == nil {
		err = s.ClearAuthFailures(ip)
	}
	return err
}

// IPBans lists active bans (expired temporary ones are removed).
func (s *Store) IPBans(now time.Time) ([]IPBan, error) {
	if _, err := s.db.Exec(`DELETE FROM ip_bans WHERE until != 0 AND until < ?`, now.Unix()); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT ip, until, reason, created_at, fw, rule, level, proxied FROM ip_bans ORDER BY until = 0 DESC, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IPBan
	for rows.Next() {
		var b IPBan
		var until, created int64
		if err := rows.Scan(&b.IP, &until, &b.Reason, &created, &b.Firewall, &b.Rule, &b.Level, &b.Proxied); err != nil {
			return nil, err
		}
		if until != 0 {
			b.Until = time.Unix(until, 0)
		}
		b.Created = time.Unix(created, 0)
		out = append(out, b)
	}
	return out, rows.Err()
}
