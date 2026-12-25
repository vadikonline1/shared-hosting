package store

import (
	"database/sql"
	"errors"
	"time"
)

// Allow is an address or network that is never blocked.
type Allow struct {
	CIDR    string
	Note    string
	Auto    bool // added by the panel (an administrator's address)
	Created time.Time
	Expires time.Time // zero = permanent
}

func (s *Store) Allows(now time.Time) ([]Allow, error) {
	if _, err := s.db.Exec(`DELETE FROM ip_allow WHERE expires_at > 0 AND expires_at <= ?`, now.Unix()); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT cidr, note, auto, created_at, expires_at FROM ip_allow ORDER BY auto, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Allow
	for rows.Next() {
		var a Allow
		var created, exp int64
		if err := rows.Scan(&a.CIDR, &a.Note, &a.Auto, &created, &exp); err != nil {
			return nil, err
		}
		a.Created, a.Expires = time.Unix(created, 0), timeOrZero(exp)
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveAllow adds an entry. An automatic entry only extends another
// automatic one; it never replaces what an administrator added.
func (s *Store) SaveAllow(a Allow) error {
	q := `INSERT INTO ip_allow(cidr, note, auto, created_at, expires_at) VALUES(?,?,?,?,?)
		ON CONFLICT(cidr) DO UPDATE SET note=excluded.note, auto=excluded.auto, expires_at=excluded.expires_at`
	if a.Auto {
		q += ` WHERE ip_allow.auto = 1`
	}
	_, err := s.db.Exec(q, a.CIDR, a.Note, a.Auto, time.Now().Unix(), unixOrZero(a.Expires))
	return err
}

func (s *Store) DeleteAllow(cidr string) error {
	return affected(s.db.Exec(`DELETE FROM ip_allow WHERE cidr=?`, cidr))
}

// SetFirewallBan replaces the ban of an address or network with one the
// firewall applies (package shield).
func (s *Store) SetFirewallBan(b IPBan) error {
	_, err := s.db.Exec(`INSERT INTO ip_bans(ip, until, reason, created_at, fw, rule, level, proxied) VALUES(?,?,?,?,1,?,?,?)
		ON CONFLICT(ip) DO UPDATE SET until=excluded.until, reason=excluded.reason, created_at=excluded.created_at,
		  fw=1, rule=excluded.rule, level=excluded.level, proxied=MAX(ip_bans.proxied, excluded.proxied)`,
		b.IP, unixOrZero(b.Until), b.Reason, b.Created.Unix(), b.Rule, b.Level, b.Proxied)
	return err
}

// UnbanAll removes every ban and forgets all offences.
func (s *Store) UnbanAll() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM ip_bans`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	for _, q := range []string{`DELETE FROM auth_failures`, `DELETE FROM ip_offenders`} {
		if _, err := s.db.Exec(q); err != nil {
			return n, err
		}
	}
	return n, nil
}

// OffenderLevel is the last step of the ladder ip reached, 0 when it was
// not blocked since the given time.
func (s *Store) OffenderLevel(ip string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT level FROM ip_offenders WHERE ip=? AND last_at>=?`, ip, since.Unix()).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

func (s *Store) SetOffenderLevel(ip string, level int, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO ip_offenders(ip, level, last_at) VALUES(?,?,?)
		ON CONFLICT(ip) DO UPDATE SET level=excluded.level, last_at=excluded.last_at`, ip, level, at.Unix())
	return err
}

// ShieldEvent is a line of the attack journal.
type ShieldEvent struct {
	At     time.Time
	IP     string
	Rule   string
	Action string // "ban", "monitor", "allowed", "unban", "leak"
	Until  time.Time
	Detail string
}

func (s *Store) AddShieldEvent(e ShieldEvent) error {
	_, err := s.db.Exec(`INSERT INTO shield_events(at, ip, rule, action, until, detail) VALUES(?,?,?,?,?,?)`,
		e.At.Unix(), e.IP, e.Rule, e.Action, unixOrZero(e.Until), e.Detail)
	return err
}

// ShieldEvents lists the newest events, optionally of one address.
func (s *Store) ShieldEvents(ip string, limit int) ([]ShieldEvent, error) {
	rows, err := s.db.Query(`SELECT at, ip, rule, action, until, detail FROM shield_events WHERE ?='' OR ip=? ORDER BY id DESC LIMIT ?`, ip, ip, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ShieldEvent
	for rows.Next() {
		var e ShieldEvent
		var at, until int64
		if err := rows.Scan(&at, &e.IP, &e.Rule, &e.Action, &until, &e.Detail); err != nil {
			return nil, err
		}
		e.At, e.Until = time.Unix(at, 0), timeOrZero(until)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ShieldCounts counts the bans per rule since a time.
func (s *Store) ShieldCounts(since time.Time) (map[string]int, error) {
	rows, err := s.db.Query(`SELECT rule, COUNT(*) FROM shield_events WHERE action IN ('ban','monitor') AND at>=? GROUP BY rule`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// PruneShield drops old journal lines and forgotten offenders.
func (s *Store) PruneShield(events, offenders time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM shield_events WHERE at<? OR id <= (SELECT MAX(id) FROM shield_events) - 50000`, events.Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM ip_offenders WHERE last_at<?`, offenders.Unix())
	return err
}
