package store

import "time"

// BotHit is a robot on a site on one day.
type BotHit struct {
	Day             int64
	Site, Kind, Bot string
}

// BotCount counts requests; Refused are the ones answered with 403.
type BotCount struct{ Hits, Refused int }

// BotSum is a robot's requests over several days.
type BotSum struct {
	Kind, Bot string
	BotCount
	Sites int
	Last  time.Time // its last day
}

// SetSiteBots saves which robots a site refuses ("" = as the server).
func (s *Store) SetSiteBots(id int64, v string) error {
	return affected(s.db.Exec(`UPDATE sites SET bots=? WHERE id=?`, v, id))
}

// AddBotHits adds new counts and drops the days before old.
func (s *Store) AddBotHits(m map[BotHit]BotCount, old time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, c := range m {
		if _, err := tx.Exec(`INSERT INTO bot_hits(day, site, kind, bot, hits, refused) VALUES(?,?,?,?,?,?)
			ON CONFLICT(day, site, bot) DO UPDATE SET kind=excluded.kind, hits=hits+excluded.hits, refused=refused+excluded.refused`,
			k.Day, k.Site, k.Kind, k.Bot, c.Hits, c.Refused); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM bot_hits WHERE day<?`, old.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// BotSums are the robots seen since a day, most active first; site "" = all.
func (s *Store) BotSums(site string, since time.Time) ([]BotSum, error) {
	rows, err := s.db.Query(`SELECT kind, bot, SUM(hits), SUM(refused), COUNT(DISTINCT site), MAX(day) FROM bot_hits
		WHERE day>=? AND (?='' OR site=?) GROUP BY kind, bot ORDER BY SUM(hits) DESC, bot LIMIT 100`, since.Unix(), site, site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BotSum
	for rows.Next() {
		var b BotSum
		var last int64
		if err := rows.Scan(&b.Kind, &b.Bot, &b.Hits, &b.Refused, &b.Sites, &last); err != nil {
			return nil, err
		}
		b.Last = time.Unix(last, 0)
		out = append(out, b)
	}
	return out, rows.Err()
}
