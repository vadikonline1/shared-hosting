package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/notify"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestNotificationChannels(t *testing.T) {
	e := newEnv(t)
	var texts []string
	refuse := false
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse {
			w.WriteHeader(404)
			w.Write([]byte("no_service"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/bot") {
			r.ParseForm()
			texts = append(texts, r.PostForm.Get("chat_id")+" "+r.PostForm.Get("text"))
			w.Write([]byte(`{"ok":true}`))
			return
		}
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		texts = append(texts, m["text"].(string))
		w.Write([]byte("ok"))
	}))
	defer svc.Close()
	addr, mails := fakeSMTP(t)
	e.srv.Channels = &notify.Personal{Store: e.srv.Store, Mailer: &notify.Mailer{Addr: addr, From: "hpanel@panel.host.ro"},
		ServerMail: "root@host.ro", Base: map[string]string{notify.KindSlack: svc.URL, notify.KindTelegram: svc.URL}}
	e.login()
	codeRe := regexp.MustCompile(`Cod de conectare: ([0-9]{6})`)
	st := e.srv.Store
	u, _ := st.UserByName("admin")
	on := func() int { l, _ := e.srv.Channels.Targets(*u); return len(l) }
	hook := "https://hooks.slack.com/services/T0123ABC/B0123ABC/abcdefghijklmnopqrstuvwx"

	if _, body := e.get("/account"); !strings.Contains(body, "1 canal activ") || !strings.Contains(body, "root@host.ro (adresa dată la instalare)") {
		t.Fatal("channels card missing")
	}
	// The installation address is the admin's E-mail channel.
	if _, body := e.post("/account/notify/email/off", url.Values{}); !strings.Contains(body, "nu mai primește") || !strings.Contains(body, "niciun canal") || e.srv.Channels.ServerMailOn() {
		t.Fatal("server address not turned off")
	}
	e.post("/account/notify/email/on", url.Values{})
	if !e.srv.Channels.ServerMailOn() {
		t.Fatal("server address not turned on again")
	}
	// A failing test connects nothing and keeps what was typed.
	refuse = true
	if code, body := e.post("/account/notify/slack/test", url.Values{"url": {hook}}); code != 422 || !strings.Contains(body, "nu mai există") || !strings.Contains(body, hook) {
		t.Fatalf("failed test: %d", code)
	}
	refuse = false
	e.get("/account")
	e.post("/account/notify/slack/test", url.Values{"url": {"http://127.0.0.1:8090/x"}})
	if len(texts) != 0 || on() != 0 {
		t.Fatal("bad address used")
	}
	// The test message arrives, but only its code connects the channel.
	e.get("/account")
	if _, body := e.post("/account/notify/slack/test", url.Values{"url": {hook}}); !strings.Contains(body, "Codul din mesajul de test") || strings.Contains(body, hook) {
		t.Fatal("code not asked, or the secret is shown")
	}
	m := codeRe.FindStringSubmatch(texts[0])
	if m == nil || on() != 0 {
		t.Fatalf("connected without a code: %v", texts)
	}
	wrong := "000000"
	if m[1] == wrong {
		wrong = "111111"
	}
	if _, body := e.post("/account/notify/slack/confirm", url.Values{"code": {wrong}}); !strings.Contains(body, "nu e corect") || on() != 0 {
		t.Fatal("wrong code accepted")
	}
	if _, body := e.post("/account/notify/slack/confirm", url.Values{"code": {m[1][:3] + " " + m[1][3:]}}); !strings.Contains(body, "Slack e conectat") || on() != 1 {
		t.Fatal("not connected")
	}
	if _, body := e.post("/account/notify/server/off", url.Values{}); !strings.Contains(body, "nu mai primește") || e.srv.Channels.ServerMailOn() {
		t.Fatal("server address still on")
	}
	e.post("/account/notify/slack/off", url.Values{})
	if on() != 0 {
		t.Fatal("still on")
	}
	e.post("/account/notify/slack/on", url.Values{})

	// Telegram: the working chat stays until the new one is confirmed, and
	// an empty token field keeps the token. Five wrong codes end the test.
	tok := "123456789:" + strings.Repeat("A", 35)
	e.post("/account/notify/telegram/test", url.Values{"token": {tok}, "chat": {"42"}})
	e.post("/account/notify/telegram/confirm", url.Values{"code": {codeRe.FindStringSubmatch(texts[len(texts)-1])[1]}})
	if on() != 2 {
		t.Fatal("Telegram not connected")
	}
	e.post("/account/notify/telegram/test", url.Values{"chat": {"43"}})
	last := texts[len(texts)-1]
	if !strings.HasPrefix(last, "43 ") {
		t.Fatal(last)
	}
	if c, _ := st.UserChannels(u.ID); !strings.Contains(c["telegram"].Config, `"42"`) || !strings.Contains(c["telegram"].Pending, tok) {
		t.Fatalf("%+v", c["telegram"])
	}
	for range 5 {
		e.post("/account/notify/telegram/confirm", url.Values{"code": {"x"}})
	}
	if _, body := e.post("/account/notify/telegram/confirm", url.Values{"code": {codeRe.FindStringSubmatch(last)[1]}}); !strings.Contains(body, "a expirat") {
		t.Fatal("tries not limited")
	}
	// An expired code.
	e.post("/account/notify/telegram/test", url.Values{"chat": {"43"}})
	timeNow = func() time.Time { return time.Now().Add(codeTTL + time.Minute) }
	_, body := e.post("/account/notify/telegram/confirm", url.Values{"code": {codeRe.FindStringSubmatch(texts[len(texts)-1])[1]}})
	timeNow = time.Now
	if !strings.Contains(body, "a expirat") {
		t.Fatal("expired code accepted")
	}
	// E-mail: the code goes to the new address.
	e.get("/account")
	e.post("/account/notify/email/test", url.Values{"to": {"Eu@x.ro"}})
	select {
	case msg := <-mails:
		if !strings.Contains(msg, "eu@x.ro") {
			t.Fatal(msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no mail")
	}
	e.post("/account/notify/slack/remove", url.Values{})
	if on() != 1 {
		t.Fatal("not removed")
	}
	// Test messages are limited.
	n := len(texts)
	for range 20 {
		e.post("/account/notify/telegram/test", url.Values{"chat": {"43"}})
	}
	if sent := len(texts) - n; sent == 0 || sent > 15 {
		t.Fatalf("%d test messages", sent)
	}
	if code, _ := e.post("/account/notify/pigeon/test", url.Values{}); code != 404 {
		t.Fatal("unknown channel")
	}

	// The installation address connected by the admin: one switch for both,
	// and disconnecting it must not bring the messages back.
	st.SetSetting(notify.SettingServerMail, "")
	for _, op := range []string{"off", "remove"} {
		st.SetChannelPending(u.ID, "email", notify.Config{To: "root@host.ro"}.String(), "h", time.Now().Add(time.Minute))
		st.ConfirmChannel(u.ID, "email", "h", time.Now())
		st.SetSetting(notify.SettingServerMail, "")
		e.post("/account/notify/email/"+op, url.Values{})
		if e.srv.Channels.ServerMailOn() {
			t.Fatalf("still on after %s", op)
		}
	}

	// A client: own channels only, on by default at the account's address.
	hash, _ := auth.HashPassword("parola-ion-123")
	id, _ := st.CreateUser("ion", hash, store.RoleClient)
	ion := e.as()
	ion.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	st.SetEmail(id, "ion@x.ro")
	if _, body := ion.get("/account"); !strings.Contains(body, "adresa contului") || strings.Contains(body, "root@host.ro") {
		t.Fatal("client's page")
	}
	if code, _ := ion.post("/account/notify/server/on", url.Values{}); code != 404 {
		t.Fatal("client changed the server's address")
	}
}
