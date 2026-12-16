package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTelegramSettings(t *testing.T) {
	var got url.Values
	var path string
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got, path = r.PostForm, r.URL.Path
		if r.PostForm.Get("chat_id") == "999" {
			w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer tg.Close()
	e := newEnv(t)
	e.srv.TelegramURL = tg.URL
	e.login()
	e.get("/settings")
	tok := "123456789:AAH" + strings.Repeat("x", 32)
	// Bad token refused.
	e.post("/settings", url.Values{"section": {"telegram"}, "tg_token": {"nope"}, "tg_chat": {"1"}})
	if e.srv.Store.Setting(SettingTGToken) != "" {
		t.Fatal("invalid token saved")
	}
	// Failing test message: nothing saved, error shown.
	if _, body := e.post("/settings", url.Values{"section": {"telegram"}, "tg_token": {tok}, "tg_chat": {"999"}, "test": {"1"}}); !strings.Contains(body, "chat not found") {
		t.Fatal("Telegram error not shown")
	}
	if e.srv.Store.Setting(SettingTGToken) != "" {
		t.Fatal("saved although the test failed")
	}
	e.get("/settings")
	if _, body := e.post("/settings", url.Values{"section": {"telegram"}, "tg_token": {tok}, "tg_chat": {"-100123"}, "test": {"1"}, "daily": {"1"}}); !strings.Contains(body, "Telegram activ") {
		t.Fatal("not active after saving")
	}
	if path != "/bot"+tok+"/sendMessage" || got.Get("chat_id") != "-100123" || !strings.Contains(got.Get("text"), "funcționează") {
		t.Fatalf("request: %s %v", path, got)
	}
	// The page never shows the whole token; an empty field keeps it.
	_, body := e.get("/settings")
	if strings.Contains(body, tok) {
		t.Fatal("token shown in the page")
	}
	e.post("/settings", url.Values{"section": {"telegram"}, "tg_chat": {"42"}})
	if e.srv.Store.Setting(SettingTGToken) != tok || e.srv.Store.Setting(SettingTGChat) != "42" {
		t.Fatal("token not kept")
	}
	if e.srv.Store.Setting(SettingNotifyDaily) != "off" {
		t.Fatal("daily report not turned off when unchecked")
	}
	e.get("/settings")
	e.post("/settings", url.Values{"section": {"telegram"}, "remove": {"1"}})
	if e.srv.Store.Setting(SettingTGToken) != "" {
		t.Fatal("not removed")
	}
}
