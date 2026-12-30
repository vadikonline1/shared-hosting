package sites

import (
	"github.com/vadikonline1/shared-hosting/internal/bots"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// SettingBots is which robots sites without their own choice refuse
// (bots.Set; "" = bots.Default).
const SettingBots = "bots"

// BotDefault is what the server refuses on sites without their own choice.
func (m *Manager) BotDefault() bots.Set {
	if s, ok := bots.Parse(m.Store.Setting(SettingBots)); ok {
		return s
	}
	return bots.Default()
}

// BotSet is what a site refuses.
func (m *Manager) BotSet(s *store.Site) bots.Set {
	if set, ok := bots.Parse(s.Bots); ok {
		return set
	}
	return m.BotDefault()
}

// SetBotDefault changes what the server refuses.
func (m *Manager) SetBotDefault(s bots.Set) error {
	if err := m.Store.SetSetting(SettingBots, s.String()); err != nil {
		return err
	}
	return m.Apply()
}

// SetSiteBots saves a site's own choice; inherit follows the server again.
func (m *Manager) SetSiteBots(id int64, s bots.Set, inherit bool) error {
	v := s.String()
	if inherit {
		v = ""
	}
	if err := m.Store.SetSiteBots(id, v); err != nil {
		return err
	}
	return m.Apply()
}
