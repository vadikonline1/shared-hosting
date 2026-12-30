package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Telegram sends messages through a bot (token from @BotFather) to a chat
// or to one topic of a group.
type Telegram struct {
	Token, ChatID string
	// TopicID is the topic (message_thread_id) of a forum group; empty: the
	// chat itself.
	TopicID string
	// BaseURL is https://api.telegram.org (replaced in tests).
	BaseURL string
	Client  *http.Client
}

var (
	tokenRe = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,64}$`)
	chatRe  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
	topicRe = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	// A topic link ("Copy link" in Telegram), optionally of a message in it:
	// t.me/c/<group>/<topic>[/<message>] or t.me/<name>/<topic>[/<message>].
	linkRe = regexp.MustCompile(`^(?:https?://)?(?:t|telegram)\.me/(?:c/([0-9]{1,16})|([A-Za-z][A-Za-z0-9_]{4,31}))/([0-9]{1,10})(?:/[0-9]+)?/?(?:\?.*)?$`)
)

// generalTopic is the id of "General" in every forum group. Telegram refuses
// it as message_thread_id; messages without a topic arrive there.
const generalTopic = "1"

// ParseTopicLink splits a topic link into the chat id and the topic id.
func ParseTopicLink(link string) (chat, topic string, ok bool) {
	m := linkRe.FindStringSubmatch(link)
	if m == nil {
		return "", "", false
	}
	if m[1] != "" {
		return "-100" + m[1], m[3], true
	}
	return "@" + m[2], m[3], true
}

// ValidTelegram checks a bot token, chat id and topic id (may be empty)
// before they are saved.
func ValidTelegram(token, chat, topic string) error {
	if !tokenRe.MatchString(token) {
		return fmt.Errorf("token Telegram invalid (formatul de la @BotFather: 123456789:AA...)")
	}
	if !chatRe.MatchString(chat) {
		return fmt.Errorf("chat id invalid (un număr, ex. 123456789 sau -100123..., ori @canal)")
	}
	if topic != "" && !topicRe.MatchString(topic) {
		return fmt.Errorf("topic id invalid (un număr, ex. 45, ori linkul topicului: https://t.me/c/1234567890/45)")
	}
	return nil
}

func (t *Telegram) On() bool { return t != nil && t.Token != "" && t.ChatID != "" }

// SendOrGeneral is Send, but when the topic was deleted or closed meanwhile
// the message goes to the group itself, so that an alert is not lost.
func (t *Telegram) SendOrGeneral(ctx context.Context, text string) error {
	err := t.Send(ctx, text)
	if err == nil || t.TopicID == "" {
		return err
	}
	if e := strings.ToLower(err.Error()); !strings.Contains(e, "thread not found") && !strings.Contains(e, "topic_closed") && !strings.Contains(e, "topic_deleted") {
		return err
	}
	g := *t
	g.TopicID = ""
	return g.Send(ctx, text)
}

// Send posts one message (plain text, at most 4000 characters).
func (t *Telegram) Send(ctx context.Context, text string) error {
	if !t.On() {
		return nil
	}
	// Cut between characters: Telegram refuses text that is not valid UTF-8,
	// and a long alert would be lost.
	if r := []rune(text); len(r) > 4000 {
		text = string(r[:4000]) + "…"
	}
	text = strings.ToValidUTF8(text, "?")
	base := t.BaseURL
	if base == "" {
		base = "https://api.telegram.org"
	}
	c := t.Client
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	form := url.Values{"chat_id": {t.ChatID}, "text": {text}, "disable_web_page_preview": {"true"}}
	if t.TopicID != "" && t.TopicID != generalTopic {
		form.Set("message_thread_id", t.TopicID)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/bot"+t.Token+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		// The URL holds the token: never return it in the error.
		return fmt.Errorf("Telegram indisponibil")
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if !out.OK {
		if out.Description == "" {
			out.Description = resp.Status
		}
		return fmt.Errorf("Telegram: %s", out.Description)
	}
	return nil
}
