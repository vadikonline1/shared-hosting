package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/notify"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

const (
	SettingTGToken     = "telegram_token"
	SettingTGChat      = "telegram_chat"
	SettingTGTopic     = "telegram_topic" // topic of a forum group, optional
	SettingNotifyDaily = "notify_daily"   // "off" disables the daily report
)

func mask(v string) string {
	if len(v) <= 8 {
		return ""
	}
	return v[:4] + strings.Repeat("•", 8) + v[len(v)-4:]
}

// TelegramFrom reads the bot settings (used by the notification hub).
func TelegramFrom(st *store.Store) *notify.Telegram {
	return &notify.Telegram{Token: st.Setting(SettingTGToken), ChatID: st.Setting(SettingTGChat), TopicID: st.Setting(SettingTGTopic)}
}

// saveTelegram stores the bot token and chat; with "test" it sends a test
// message first and saves nothing if that fails.
func (s *Server) saveTelegram(r *http.Request) (bool, error) {
	daily := "off"
	if r.FormValue("daily") == "1" {
		daily = ""
	}
	if err := s.Store.SetSetting(SettingNotifyDaily, daily); err != nil {
		return false, err
	}
	if r.FormValue("remove") == "1" {
		if err := s.Store.SetSetting(SettingTGToken, ""); err != nil {
			return false, err
		}
		if err := s.Store.SetSetting(SettingTGTopic, ""); err != nil {
			return false, err
		}
		return false, s.Store.SetSetting(SettingTGChat, "")
	}
	tok := strings.TrimSpace(r.FormValue("tg_token"))
	if tok == "" {
		tok = s.Store.Setting(SettingTGToken) // kept
	}
	chat := strings.TrimSpace(r.FormValue("tg_chat"))
	topic := strings.TrimSpace(r.FormValue("tg_topic"))
	// A pasted topic link, in either field, holds both ids.
	if c, tp, ok := notify.ParseTopicLink(topic); ok {
		chat, topic = c, tp
	} else if c, tp, ok := notify.ParseTopicLink(chat); ok {
		chat, topic = c, tp
	}
	if tok == "" && chat == "" && topic == "" {
		return false, nil
	}
	if err := notify.ValidTelegram(tok, chat, topic); err != nil {
		return false, err
	}
	test := r.FormValue("test") == "1"
	if test {
		t := &notify.Telegram{Token: tok, ChatID: chat, TopicID: topic, BaseURL: s.TelegramURL}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		if err := t.Send(ctx, "✅ hpanel ("+s.PanelHost+"): notificările Telegram funcționează."); err != nil {
			return false, err
		}
	}
	if err := s.Store.SetSetting(SettingTGToken, tok); err != nil {
		return false, err
	}
	if err := s.Store.SetSetting(SettingTGTopic, topic); err != nil {
		return false, err
	}
	return test, s.Store.SetSetting(SettingTGChat, chat)
}
