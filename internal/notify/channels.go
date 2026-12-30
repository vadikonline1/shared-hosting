package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Kinds of channels a user can receive notifications on.
const (
	KindEmail    = "email"
	KindTelegram = "telegram"
	KindSlack    = "slack"
	KindDiscord  = "discord"
)

// Kinds lists them in the order the panel shows them.
var Kinds = []string{KindTelegram, KindEmail, KindSlack, KindDiscord}

// Config is one destination. Fields used depend on the kind.
type Config struct {
	To    string `json:"to,omitempty"`    // e-mail
	Token string `json:"token,omitempty"` // Telegram bot
	Chat  string `json:"chat,omitempty"`  // Telegram chat
	Topic string `json:"topic,omitempty"` // Telegram topic or Discord thread
	URL   string `json:"url,omitempty"`   // Slack or Discord webhook
}

func (c Config) String() string { b, _ := json.Marshal(c); return string(b) }

// ParseConfig reads what String wrote; ok is false for an empty one.
func ParseConfig(s string) (c Config, ok bool) {
	return c, s != "" && json.Unmarshal([]byte(s), &c) == nil
}

// The panel posts only to these exact addresses, never to a URL of the
// user's choice: it could otherwise be made to call internal services.
var (
	slackRe    = regexp.MustCompile(`^https://hooks\.slack(?:-gov)?\.com/services/T[A-Za-z0-9]{2,20}/B[A-Za-z0-9]{2,20}/[A-Za-z0-9]{10,64}$`)
	discordRe  = regexp.MustCompile(`^https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v[0-9]{1,2}/)?webhooks/([0-9]{15,22})/([A-Za-z0-9_-]{30,120})/?(?:\?thread_id=([0-9]{15,22}))?$`)
	discordIDs = regexp.MustCompile(`^[0-9]{15,22}$`)
)

// Clean checks what the user typed for a channel and brings it to one form.
func (c Config) Clean(kind string) (Config, error) {
	c = Config{To: strings.TrimSpace(c.To), Token: strings.TrimSpace(c.Token), Chat: strings.TrimSpace(c.Chat),
		Topic: strings.TrimSpace(c.Topic), URL: strings.TrimSpace(c.URL)}
	switch kind {
	case KindEmail:
		a, err := mail.ParseAddress(c.To)
		if err != nil || a.Address != c.To || len(c.To) > 200 || strings.ContainsAny(c.To, "\r\n<> ") {
			return c, errors.New("adresă de e-mail invalidă")
		}
		return Config{To: strings.ToLower(c.To)}, nil
	case KindTelegram:
		// A pasted topic link, in either field, holds both ids.
		if ch, tp, ok := ParseTopicLink(c.Topic); ok {
			c.Chat, c.Topic = ch, tp
		} else if ch, tp, ok := ParseTopicLink(c.Chat); ok {
			c.Chat, c.Topic = ch, tp
		}
		return Config{Token: c.Token, Chat: c.Chat, Topic: c.Topic}, ValidTelegram(c.Token, c.Chat, c.Topic)
	case KindSlack:
		if !slackRe.MatchString(c.URL) {
			return c, errors.New("webhook Slack invalid (formatul: https://hooks.slack.com/services/T.../B.../...)")
		}
		return Config{URL: c.URL}, nil
	case KindDiscord:
		m := discordRe.FindStringSubmatch(c.URL)
		if m == nil {
			return c, errors.New("webhook Discord invalid (formatul: https://discord.com/api/webhooks/<id>/<token>)")
		}
		if c.Topic == "" {
			c.Topic = m[3]
		}
		if c.Topic != "" && !discordIDs.MatchString(c.Topic) {
			return c, errors.New("ID-ul threadului Discord e invalid (un număr de 17-20 de cifre)")
		}
		return Config{URL: "https://discord.com/api/webhooks/" + m[1] + "/" + m[2], Topic: c.Topic}, nil
	}
	return c, errors.New("canal necunoscut")
}

// Label describes a destination without its secrets.
func (c Config) Label(kind string) string {
	switch kind {
	case KindEmail:
		return c.To
	case KindTelegram:
		bot, _, _ := strings.Cut(c.Token, ":")
		s := "bot " + bot + ", chat " + c.Chat
		if c.Topic != "" {
			s += ", topic " + c.Topic
		}
		return s
	case KindSlack:
		p := strings.Split(c.URL, "/")
		if len(p) < 7 {
			return "Slack"
		}
		return "workspace " + p[4] + ", webhook " + p[5]
	case KindDiscord:
		p := strings.Split(c.URL, "/")
		if len(p) < 7 {
			return "Discord"
		}
		s := "webhook " + p[5]
		if c.Topic != "" {
			s += ", thread " + c.Topic
		}
		return s
	}
	return ""
}

// webhookClient follows no redirects: the address was checked, a redirect
// target was not.
var webhookClient = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// maxWait is the longest pause a service may ask for before the one retry.
const maxWait = 10 * time.Second

// postJSON sends v and returns the status and the start of the answer. When
// the service asks to slow down, it waits and tries once more. Errors never
// hold the URL, which is a secret.
func postJSON(ctx context.Context, name, addr string, v any) (int, []byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return 0, nil, err
	}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, "POST", addr, bytes.NewReader(b))
		if err != nil {
			return 0, nil, fmt.Errorf("%s: adresă invalidă", name)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := webhookClient.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("%s indisponibil", name)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests || try > 0 {
			return resp.StatusCode, body, nil
		}
		wait := time.Second
		if s, err := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64); err == nil && s >= 0 {
			if s > maxWait.Seconds() {
				return resp.StatusCode, body, nil
			}
			wait = time.Duration(s * float64(time.Second))
		}
		select {
		case <-ctx.Done():
			return 0, nil, fmt.Errorf("%s indisponibil", name)
		case <-time.After(wait):
		}
	}
}

func cut(text string, n int) string {
	text = strings.ToValidUTF8(text, "?")
	if r := []rune(text); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return text
}

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func sendSlack(ctx context.Context, addr, text string) error {
	// Escaped, so that a name in the message can't mention the whole channel.
	code, body, err := postJSON(ctx, "Slack", addr, map[string]any{
		"text": slackEscape.Replace(cut(text, 12000)), "mrkdwn": false, "unfurl_links": false, "unfurl_media": false,
	})
	if err != nil || code == http.StatusOK {
		return err
	}
	switch reason := string(body); {
	case strings.Contains(reason, "no_service"), strings.Contains(reason, "no_team"), strings.Contains(reason, "invalid_token"), strings.Contains(reason, "no_active_hooks"):
		return errors.New("Slack: webhook-ul nu mai există sau a fost dezactivat")
	case strings.Contains(reason, "channel_is_archived"), strings.Contains(reason, "channel_not_found"):
		return errors.New("Slack: canalul a fost arhivat sau șters")
	case strings.Contains(reason, "action_prohibited"):
		return errors.New("Slack: administratorul workspace-ului nu permite mesaje în acest canal")
	}
	return fmt.Errorf("Slack: a răspuns cu codul %d", code)
}

// discordMax is Discord's limit for one message; longer texts are split in
// at most discordParts messages.
const (
	discordMax   = 2000
	discordParts = 3
)

var discordEscape = strings.NewReplacer(`\`, `\\`, "*", `\*`, "`", "\\`", "~", `\~`, "|", `\|`, "[", `\[`, "]", `\]`)

// split cuts text in pieces of at most n characters, at line ends if it can.
func split(text string, n, parts int) []string {
	var out []string
	r := []rune(text)
	for len(r) > n && len(out) < parts-1 {
		at := n
		for i := n - 1; i > n/2; i-- {
			if r[i] == '\n' {
				at = i
				break
			}
		}
		out = append(out, string(r[:at]))
		r = r[at:]
		for len(r) > 0 && r[0] == '\n' {
			r = r[1:]
		}
	}
	return append(out, cut(string(r), n))
}

func sendDiscord(ctx context.Context, addr, thread, text string) error {
	q := url.Values{"wait": {"true"}}
	if thread != "" {
		q.Set("thread_id", thread)
	}
	for _, part := range split(discordEscape.Replace(strings.ToValidUTF8(text, "?")), discordMax, discordParts) {
		code, body, err := postJSON(ctx, "Discord", addr+"?"+q.Encode(), map[string]any{
			"content": part, "flags": 4, // no link previews
			"allowed_mentions": map[string]any{"parse": []string{}},
		})
		if err != nil {
			return err
		}
		if code == http.StatusOK || code == http.StatusNoContent {
			continue
		}
		var e struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &e)
		switch {
		case e.Code == 10015 || e.Code == 50027:
			return errors.New("Discord: webhook-ul nu mai există sau tokenul e greșit")
		case e.Code == 10003:
			return errors.New("Discord: canalul sau threadul nu există")
		case e.Message != "":
			return fmt.Errorf("Discord: %s", cut(e.Message, 200))
		}
		return fmt.Errorf("Discord: a răspuns cu codul %d", code)
	}
	return nil
}

// telegramHint adds what to do to the errors people meet most.
func telegramHint(err error) error {
	if err == nil {
		return nil
	}
	e := strings.ToLower(err.Error())
	switch {
	case strings.Contains(e, "unauthorized"), strings.HasSuffix(e, "not found") && !strings.Contains(e, "chat") && !strings.Contains(e, "thread"):
		return fmt.Errorf("%w. Tokenul botului e greșit sau a fost revocat, ia-l din nou de la @BotFather", err)
	case strings.Contains(e, "chat not found"), strings.Contains(e, "can't initiate"):
		return fmt.Errorf("%w. Deschide botul în Telegram și apasă Start (sau adaugă-l în grup), apoi verifică chat ID-ul", err)
	case strings.Contains(e, "blocked by the user"):
		return fmt.Errorf("%w. Deblochează botul în Telegram", err)
	}
	return err
}
