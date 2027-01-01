package notify

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// SettingServerMail is "off" when the administrators no longer want messages
// at the address given at installation.
const SettingServerMail = "notify_server_mail"

const sendTimeout = 30 * time.Second

// Personal sends notifications on the channels each panel user connected in
// "Contul meu".
type Personal struct {
	Store  *store.Store
	Mailer *Mailer
	// Host names the server in messages.
	Host string
	// ServerMail is the administrator's address given at installation.
	ServerMail string
	// Base replaces "https://<host>" of a service (tests), by kind.
	Base map[string]string
}

func (p *Personal) title(subject string) string {
	if p.Host == "" {
		return subject
	}
	return "[" + p.Host + "] " + subject
}

// Send delivers one message to one destination.
func (p *Personal) Send(ctx context.Context, kind string, c Config, subject, body string) error {
	text := p.title(subject)
	if body != "" {
		text += "\n\n" + body
	}
	switch kind {
	case KindEmail:
		if p.Mailer == nil || p.Mailer.Addr == "" {
			return errors.New("trimiterea de e-mail nu e configurată pe server")
		}
		return p.Mailer.SendTo(c.To, subject, body)
	case KindTelegram:
		t := &Telegram{Token: c.Token, ChatID: c.Chat, TopicID: c.Topic, BaseURL: p.Base[kind]}
		return telegramHint(t.SendOrGeneral(ctx, text))
	case KindSlack:
		return sendSlack(ctx, p.rebase(kind, c.URL), text)
	case KindDiscord:
		return sendDiscord(ctx, p.rebase(kind, c.URL), c.Topic, text)
	}
	return errors.New("canal necunoscut")
}

func (p *Personal) rebase(kind, addr string) string {
	b := p.Base[kind]
	if b == "" {
		return addr
	}
	_, rest, _ := strings.Cut(addr, "://")
	_, path, _ := strings.Cut(rest, "/")
	return b + "/" + path
}

// Target is a destination in use.
type Target struct {
	Kind   string
	Config Config
	raw    string // as stored; "" for the account's own address
	user   int64
}

func (t Target) key() string { return t.Kind + t.Config.String() }

// Targets lists where a user receives notifications now. Until a client
// chooses otherwise, that is the e-mail address of the account.
func (p *Personal) Targets(u store.User) ([]Target, error) {
	have, err := p.Store.UserChannels(u.ID)
	if err != nil {
		return nil, err
	}
	var out []Target
	for _, kind := range Kinds {
		c, found := have[kind]
		if found && !c.Enabled {
			continue
		}
		if cfg, ok := ParseConfig(c.Config); ok {
			out = append(out, Target{Kind: kind, Config: cfg, raw: c.Config, user: u.ID})
		} else if kind == KindEmail && !u.IsAdmin() && u.Email != "" {
			out = append(out, Target{Kind: kind, Config: Config{To: u.Email}, user: u.ID})
		}
	}
	return out, nil
}

// deliver sends to all targets at once and returns how many succeeded. The
// outcome is kept, so the user sees in the panel a channel that broke.
func (p *Personal) deliver(list []Target, subject, body string) int {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	sent := 0
	for _, t := range list {
		wg.Go(func() {
			err := p.Send(ctx, t.Kind, t.Config, subject, body)
			failure := ""
			if err != nil {
				failure = err.Error()
				log.Printf("notificare %s (utilizator %d): %v", t.Kind, t.user, err)
			} else {
				mu.Lock()
				sent++
				mu.Unlock()
			}
			if t.raw != "" {
				if err := p.Store.ChannelResult(t.user, t.Kind, t.raw, failure, time.Now()); err != nil {
					log.Printf("notificare: %v", err)
				}
			}
		})
	}
	wg.Wait()
	return sent
}

// ToUser notifies one user. If every channel they chose fails, the message
// goes to the e-mail address of the account, so that it is not lost; not if
// they turned e-mail off.
func (p *Personal) ToUser(u store.User, subject, body string) {
	list, err := p.Targets(u)
	if err != nil {
		log.Printf("notificare: %v", err)
		return
	}
	if len(list) == 0 || p.deliver(list, subject, body) > 0 || u.Email == "" {
		return
	}
	if have, err := p.Store.UserChannels(u.ID); err != nil {
		log.Printf("notificare: %v", err)
		return
	} else if c, ok := have[KindEmail]; ok && !c.Enabled {
		return
	}
	own := Target{Kind: KindEmail, Config: Config{To: u.Email}, user: u.ID}
	for _, t := range list {
		if t.key() == own.key() {
			return // tried already
		}
	}
	p.deliver([]Target{own}, subject, body)
}

// AdminTargets lists the channels of all administrators, each once, without
// those in skip.
func (p *Personal) AdminTargets(skip ...Target) []Target {
	users, err := p.Store.Users()
	if err != nil {
		log.Printf("notificare: %v", err)
		return nil
	}
	seen := map[string]bool{}
	for _, t := range skip {
		seen[t.key()] = true
	}
	var out []Target
	for _, u := range users {
		if !u.IsAdmin() {
			continue
		}
		list, err := p.Targets(u)
		if err != nil {
			log.Printf("notificare: %v", err)
			continue
		}
		for _, t := range list {
			if !seen[t.key()] {
				seen[t.key()] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// IsServerMail: this is the address given at installation.
func (p *Personal) IsServerMail(addr string) bool {
	return p.ServerMail != "" && strings.EqualFold(addr, p.ServerMail)
}

// ServerMailOn: the address given at installation receives messages. An
// administrator who turned off e-mail to that same address in their account
// turned it off here too.
func (p *Personal) ServerMailOn() bool {
	if p.ServerMail == "" || p.Store.Setting(SettingServerMail) == "off" {
		return false
	}
	users, err := p.Store.Users()
	if err != nil {
		log.Printf("notificare: %v", err)
		return true
	}
	for _, u := range users {
		if !u.IsAdmin() {
			continue
		}
		have, err := p.Store.UserChannels(u.ID)
		if err != nil {
			log.Printf("notificare: %v", err)
			continue
		}
		c, found := have[KindEmail]
		if cfg, ok := ParseConfig(c.Config); found && ok && !c.Enabled && p.IsServerMail(cfg.To) {
			return false
		}
	}
	return true
}
