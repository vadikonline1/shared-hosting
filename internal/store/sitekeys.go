package store

import (
	"errors"
	"strings"
	"time"
)

// ErrKeyExists is returned for a key the site already has.
var ErrKeyExists = errors.New("cheia e deja adăugată")

// SiteKey proves to a search engine that the site's owner is its user.
type SiteKey struct {
	ID        int64
	SiteID    int64
	Engine    string
	Kind      string // txt, cname, meta or file
	Name      string // of the record, the tag or the file
	Value     string // content of the record, the tag or the file
	Made      bool   // the panel made the DNS record
	CheckedAt time.Time
	Problem   string // what the last check found wrong ("" = the key is in place)
}

// AddSiteKey stores a key, refusing a second copy of it.
func (s *Store) AddSiteKey(k *SiteKey) error {
	res, err := s.db.Exec(`INSERT INTO site_keys(site_id, engine, kind, name, value) VALUES(?,?,?,?,?)`, k.SiteID, k.Engine, k.Kind, k.Name, k.Value)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrKeyExists
		}
		return err
	}
	k.ID, _ = res.LastInsertId()
	return nil
}

// SiteKeys lists the keys of a site, oldest first.
func (s *Store) SiteKeys(siteID int64) ([]SiteKey, error) {
	rows, err := s.db.Query(`SELECT id, site_id, engine, kind, name, value, made, checked_at, problem FROM site_keys WHERE site_id=? ORDER BY id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteKey
	for rows.Next() {
		var k SiteKey
		var at int64
		if err := rows.Scan(&k.ID, &k.SiteID, &k.Engine, &k.Kind, &k.Name, &k.Value, &k.Made, &at, &k.Problem); err != nil {
			return nil, err
		}
		if at > 0 {
			k.CheckedAt = time.Unix(at, 0)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// SetSiteKeyMade notes that the panel made the key's DNS record.
func (s *Store) SetSiteKeyMade(siteID, id int64) error {
	return affected(s.db.Exec(`UPDATE site_keys SET made=1 WHERE id=? AND site_id=?`, id, siteID))
}

// SetSiteKeyCheck saves the result of a check.
func (s *Store) SetSiteKeyCheck(siteID, id int64, problem string) error {
	return affected(s.db.Exec(`UPDATE site_keys SET checked_at=?, problem=? WHERE id=? AND site_id=?`, time.Now().Unix(), problem, id, siteID))
}

func (s *Store) DeleteSiteKey(siteID, id int64) error {
	return affected(s.db.Exec(`DELETE FROM site_keys WHERE id=? AND site_id=?`, id, siteID))
}
