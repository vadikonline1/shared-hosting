package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

const (
	slackURL   = "https://hooks.slack.com/services/T0123ABC/B0123ABC/abcdefghijklmnopqrstuvwx"
	discordURL = "https://discord.com/api/webhooks/123456789012345678/"
)

var discordTok = strings.Repeat("aB3_-", 13)

func TestCleanConfig(t *testing.T) {
	good := map[string]Config{
		KindEmail:    {To: " Ion@Exemplu.ro "},
		KindTelegram: {Token: "123456789:" + strings.Repeat("A", 35), Topic: "https://t.me/c/1234567890/45"},
		KindSlack:    {URL: slackURL},
		KindDiscord:  {URL: "https://ptb.discordapp.com/api/v10/webhooks/123456789012345678/" + discordTok + "?thread_id=223456789012345678"},
	}
	for kind, c := range good {
		got, err := c.Clean(kind)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		for _, secret := range []string{strings.Repeat("A", 35), discordTok, "abcdefghijklmnop"} {
			if strings.Contains(got.Label(kind), secret) {
				t.Fatalf("%s: secret in label %q", kind, got.Label(kind))
			}
		}
		switch kind {
		case KindEmail:
			if got.To != "ion@exemplu.ro" {
				t.Fatal(got.To)
			}
		case KindTelegram:
			if got.Chat != "-1001234567890" || got.Topic != "45" {
				t.Fatalf("%+v", got)
			}
		case KindDiscord:
			if got.URL != discordURL+discordTok || got.Topic != "223456789012345678" {
				t.Fatalf("%+v", got)
			}
		}
	}
	// The panel must never be pointed at another address.
	for _, u := range []string{
		"", "http://127.0.0.1:8090/", "http://hooks.slack.com/services/T0123ABC/B0123ABC/abcdefghijklmnopqrstuvwx",
		"https://hooks.slack.com.evil.ro/services/T0123ABC/B0123ABC/abcdefghijklmnop", "https://x@evil.ro/services/T0123ABC/B0123ABC/abcdefghijklmnop",
		slackURL + "/../../x", slackURL + "\n", "https://discord.com@evil.ro/api/webhooks/123456789012345678/" + discordTok,
		"https://evil.ro/api/webhooks/123456789012345678/" + discordTok, discordURL + discordTok + "?x=1", discordURL + "../../" + discordTok,
	} {
		for _, kind := range []string{KindSlack, KindDiscord} {
			if strings.TrimSpace(u) == slackURL && kind == KindSlack {
				continue // a trailing line end is trimmed
			}
			if _, err := (Config{URL: u}).Clean(kind); err == nil {
				t.Errorf("%s accepted %q", kind, u)
			}
		}
	}
}

type hook struct {
	mu   sync.Mutex
	got  []map[string]any
	path []string
	ans  func(n int, w http.ResponseWriter)
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var m map[string]any
	b, _ := io.ReadAll(r.Body)
	if json.Unmarshal(b, &m) != nil {
		m = map[string]any{"form": string(b)}
	}
	h.got, h.path = append(h.got, m), append(h.path, r.URL.String())
	if h.ans != nil {
		h.ans(len(h.got), w)
		return
	}
	w.Write([]byte(`{"ok":true}`))
}

func (h *hook) n() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.got) }

func TestWebhooks(t *testing.T) {
	h := &hook{}
	ts := httptest.NewServer(h)
	defer ts.Close()
	p := &Personal{Host: "srv", Base: map[string]string{KindSlack: ts.URL, KindDiscord: ts.URL}}
	ctx := context.Background()
	if err := p.Send(ctx, KindSlack, Config{URL: slackURL}, "Alertă <!channel>", "a & b"); err != nil {
		t.Fatal(err)
	}
	if h.path[0] != "/services/T0123ABC/B0123ABC/abcdefghijklmnopqrstuvwx" || h.got[0]["text"] != "[srv] Alertă &lt;!channel&gt;\n\na &amp; b" {
		t.Fatalf("%v %v", h.path, h.got)
	}
	// A long text is split; the mentions are off.
	h.got, h.path = nil, nil
	long := strings.Repeat("linie [x](y)\n", 300)
	if err := p.Send(ctx, KindDiscord, Config{URL: discordURL + discordTok, Topic: "223456789012345678"}, "Alertă", long); err != nil {
		t.Fatal(err)
	}
	if len(h.got) != discordParts || !strings.Contains(h.path[0], "thread_id=223456789012345678") || !strings.Contains(h.path[0], "wait=true") {
		t.Fatalf("%d %v", len(h.got), h.path)
	}
	for _, m := range h.got {
		c := m["content"].(string)
		if len([]rune(c)) > discordMax || strings.Contains(c, " [x]") {
			t.Fatalf("part: %q", c)
		}
		if am, _ := m["allowed_mentions"].(map[string]any); am == nil || len(am["parse"].([]any)) != 0 {
			t.Fatal("mentions allowed")
		}
	}
	// Asked to slow down: one retry.
	h.got = nil
	h.ans = func(n int, w http.ResponseWriter) {
		if n == 1 {
			w.Header().Set("Retry-After", "0.01")
			w.WriteHeader(429)
		}
	}
	if err := p.Send(ctx, KindSlack, Config{URL: slackURL}, "x", ""); err != nil || len(h.got) != 2 {
		t.Fatal(err, len(h.got))
	}
	// Errors are explained and never hold the address; redirects are not followed.
	for _, c := range []struct {
		kind, body, want string
		code             int
	}{
		{KindSlack, "no_service", "nu mai există", 404},
		{KindSlack, "", "codul 302", 302},
		{KindDiscord, `{"message":"Unknown Webhook","code":10015}`, "nu mai există", 404},
	} {
		h.got = nil
		h.ans = func(_ int, w http.ResponseWriter) {
			w.Header().Set("Location", ts.URL+"/evil")
			w.WriteHeader(c.code)
			w.Write([]byte(c.body))
		}
		u := map[string]string{KindSlack: slackURL, KindDiscord: discordURL + discordTok}[c.kind]
		err := p.Send(ctx, c.kind, Config{URL: u}, "x", "")
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "webhooks/") || len(h.got) != 1 {
			t.Fatalf("%+v: %v (%d requests)", c, err, len(h.got))
		}
	}
	ts.Close()
	if err := p.Send(ctx, KindSlack, Config{URL: slackURL}, "x", ""); err == nil || strings.Contains(err.Error(), "services") {
		t.Fatalf("%v", err)
	}
	if err := p.Send(ctx, KindEmail, Config{To: "a@b.ro"}, "x", ""); err == nil {
		t.Fatal("no SMTP server, but no error")
	}
}

// connect puts a destination in use, as the panel does after the code.
func connect(t *testing.T, st *store.Store, uid int64, kind string, c Config) {
	t.Helper()
	if err := st.SetChannelPending(uid, kind, c.String(), "h", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmChannel(uid, kind, "h", time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRouting(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.CreateAdmin("ana", "x")
	st.CreateAdmin("dan", "x")
	cid, _ := st.CreateUser("ion", "x", store.RoleClient)
	st.SetEmail(cid, "ion@x.ro")
	ana, _ := st.UserByName("ana")
	dan, _ := st.UserByName("dan")
	ion, _ := st.User(cid)

	addr, mails := smtpSink(t)
	h := &hook{}
	ts := httptest.NewServer(h)
	defer ts.Close()
	p := &Personal{Store: st, ServerMail: "Root@x.ro", Mailer: &Mailer{Addr: addr, From: "h@x.ro"}, Base: map[string]string{KindSlack: ts.URL, KindDiscord: ts.URL}}
	hub := &Hub{Mailer: &Mailer{Addr: addr, From: "h@x.ro", To: "Root@x.ro"}, Personal: p}
	expect := func(what string, posts int, to ...string) {
		t.Helper()
		if h.n() != posts {
			t.Fatalf("%s: %d posts, want %d", what, h.n(), posts)
		}
		got := map[string]int{}
		for range to {
			select {
			case m := <-mails:
				got[m]++
			case <-time.After(3 * time.Second):
				t.Fatalf("%s: mail missing, got %v", what, got)
			}
		}
		for _, a := range to {
			if got[a] != 1 {
				t.Fatalf("%s: %v", what, got)
			}
		}
		select {
		case m := <-mails:
			t.Fatalf("%s: extra mail to %s", what, m)
		default:
		}
		h.mu.Lock()
		h.got = nil
		h.mu.Unlock()
	}

	// As before the channels existed: server address, and the client's own.
	hub.Notify("a", "b")
	expect("default admin", 0, "Root@x.ro")
	p.ToUser(*ion, "a", "b")
	expect("default client", 0, "ion@x.ro")

	// Two admins share a Slack channel; one also uses the server's address.
	slack := Config{URL: slackURL}
	connect(t, st, ana.ID, KindSlack, slack)
	connect(t, st, dan.ID, KindSlack, slack)
	connect(t, st, dan.ID, KindEmail, Config{To: "root@x.ro"})
	hub.Notify("a", "b")
	expect("no duplicates", 1, "Root@x.ro")

	st.DeleteChannel(dan.ID, KindEmail)
	st.SetSetting(SettingServerMail, "off")
	hub.Notify("a", "b")
	expect("server address off", 1)

	// The only channel breaks: recorded, but off stays off.
	h.ans = func(_ int, w http.ResponseWriter) { w.WriteHeader(404); w.Write([]byte("no_service")) }
	hub.Notify("a", "b")
	expect("broken channel", 1)
	c, _ := st.UserChannels(ana.ID)
	if !strings.Contains(c[KindSlack].LastError, "nu mai există") {
		t.Fatalf("%+v", c)
	}
	h.ans = nil

	// E-mail to the installation address turned off in an admin's account.
	st.SetSetting(SettingServerMail, "")
	connect(t, st, ana.ID, KindEmail, Config{To: "root@x.ro"})
	hub.Notify("a", "b")
	expect("own address is the server's", 1, "Root@x.ro")
	st.SetChannelEnabled(ana.ID, KindEmail, false)
	hub.Notify("a", "b")
	expect("e-mail off in the account", 1)

	// The client chooses Discord only.
	connect(t, st, cid, KindDiscord, Config{URL: discordURL + discordTok})
	st.SetChannelEnabled(cid, KindEmail, false)
	p.ToUser(*ion, "a", "b")
	expect("client on Discord", 1)
	h.ans = func(_ int, w http.ResponseWriter) { w.WriteHeader(500) }
	p.ToUser(*ion, "a", "b")
	expect("e-mail off, Discord broken", 1)
	h.ans = nil
	st.DeleteChannel(cid, KindEmail)
	st.SetEmail(cid, "")
	ion, _ = st.User(cid)
	p.ToUser(*ion, "a", "b")
	expect("client without an address", 1)
	st.SetEmail(cid, "ion@x.ro")
	ion, _ = st.User(cid)
	h.ans = func(_ int, w http.ResponseWriter) { w.WriteHeader(500) }
	p.ToUser(*ion, "a", "b")
	expect("client, e-mail on", 1, "ion@x.ro")
	st.SetChannelEnabled(cid, KindDiscord, false)
	st.SetChannelEnabled(cid, KindEmail, false)
	p.ToUser(*ion, "a", "b")
	expect("client turned all off", 0)
}
