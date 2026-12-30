package shield

import (
	"log"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/bots"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// botDays is how long the counts of robots are kept.
const botDays = 30

// countBot remembers a request of a known robot, for the pages about them.
func (e *Engine) countBot(r Request) {
	site := r.Site()
	b := bots.Match(r.Agent)
	if site == "" || b.Kind == "" {
		return
	}
	k := store.BotHit{Day: e.now().UTC().Truncate(24 * time.Hour).Unix(), Site: site, Kind: b.Kind, Bot: b.Name}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.robots == nil {
		e.robots = map[store.BotHit]store.BotCount{}
	}
	c := e.robots[k]
	c.Hits++
	if r.Status == 403 {
		c.Refused++
	}
	e.robots[k] = c
}

func (e *Engine) saveBots() {
	e.mu.Lock()
	m := e.robots
	e.robots = nil
	e.mu.Unlock()
	if err := e.Store.AddBotHits(m, e.now().AddDate(0, 0, -botDays)); err != nil {
		log.Printf("shield: boți: %v", err)
	}
}
