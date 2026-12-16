package store

import (
	"errors"
	"strings"
	"time"
)

type FirewallRule struct {
	ID      int64
	Port    int
	Proto   string
	Source  string // canonical prefix, "" = everyone
	Note    string
	Created time.Time
	Expires time.Time // temporary rule (zero = permanent)
}

var ErrRuleExists = errors.New("regula există deja")

func (s *Store) FirewallRules() ([]FirewallRule, error) {
	rows, err := s.db.Query(`SELECT id, port, proto, source, note, created_at, expires_at FROM firewall_rules ORDER BY port, proto, source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FirewallRule
	for rows.Next() {
		var r FirewallRule
		var ts, exp int64
		if err := rows.Scan(&r.ID, &r.Port, &r.Proto, &r.Source, &r.Note, &ts, &exp); err != nil {
			return nil, err
		}
		r.Created = time.Unix(ts, 0)
		r.Expires = timeOrZero(exp)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) AddFirewallRule(r FirewallRule) error {
	_, err := s.db.Exec(`INSERT INTO firewall_rules(port, proto, source, note, created_at, expires_at) VALUES(?,?,?,?,?,?)`,
		r.Port, r.Proto, r.Source, r.Note, time.Now().Unix(), unixOrZero(r.Expires))
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrRuleExists
	}
	return err
}

func (s *Store) DeleteFirewallRule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM firewall_rules WHERE id=?`, id)
	return err
}

// DeleteExpiredFirewallRules removes temporary rules past their time.
func (s *Store) DeleteExpiredFirewallRules(now time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM firewall_rules WHERE expires_at > 0 AND expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
