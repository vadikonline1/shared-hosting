package notify

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseTopicLink(t *testing.T) {
	for in, want := range map[string][2]string{
		"https://t.me/c/1234567890/45":           {"-1001234567890", "45"},
		"https://t.me/c/1234567890/45/678":       {"-1001234567890", "45"},
		"t.me/grupul_meu/7":                      {"@grupul_meu", "7"},
		"https://t.me/c/1234567890/45/6?single":  {"-1001234567890", "45"},
		"https://t.me/c/1234567890":              {},
		"https://evil.example/t.me/c/12345678/4": {},
		"45":                                     {},
	} {
		chat, topic, ok := ParseTopicLink(in)
		if chat != want[0] || topic != want[1] || ok != (want[0] != "") {
			t.Errorf("%s: %q %q %v", in, chat, topic, ok)
		}
	}
}

func TestHubTopic(t *testing.T) {
	var threads []string
	refuse := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		th := r.PostFormValue("message_thread_id")
		threads = append(threads, th)
		if th != "" && refuse != "" {
			w.WriteHeader(400)
			w.Write([]byte(`{"ok":false,"description":"` + refuse + `"}`))
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	for _, c := range []struct{ topic, refuse, want string }{
		{"45", "", "45"},
		{"", "", ""},
		{"1", "", ""}, // General: Telegram refuses the id 1
		{"45", "Bad Request: message thread not found", "45,"},
		{"45", "Bad Request: TOPIC_CLOSED", "45,"},
		{"45", "Forbidden: bot was kicked", "45"},
	} {
		threads, refuse = nil, c.refuse
		h := &Hub{Telegram: func() *Telegram {
			return &Telegram{Token: "t", ChatID: "-1001", TopicID: c.topic, BaseURL: srv.URL}
		}}
		h.Notify("s", "b")
		if got := strings.Join(threads, ","); len(threads) == 0 || got != c.want {
			t.Errorf("%+v: sent to %q", c, got)
		}
	}
}
