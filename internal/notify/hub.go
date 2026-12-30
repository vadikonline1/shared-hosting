package notify

import (
	"context"
	"log"
	"strings"
	"time"
)

// Hub sends an event about the server to every administrator: the address
// given at installation, the server's Telegram (Settings) and the channels
// each administrator connected in "Contul meu".
type Hub struct {
	Mailer *Mailer
	// Telegram returns the current bot settings (read from Settings on
	// every send, so changes apply at once). Nil: no Telegram.
	Telegram func() *Telegram
	// Personal holds the administrators' own channels. Nil: none.
	Personal *Personal
	// Host names the server in messages.
	Host string
}

// Notify sends subject and body. Errors are logged, never returned: a
// notification must not break what triggered it.
func (h *Hub) Notify(subject, body string) {
	if h == nil {
		return
	}
	var tg *Telegram
	if h.Telegram != nil {
		if t := h.Telegram(); t.On() {
			tg = t
		}
	}
	mail := h.Mailer != nil && h.Mailer.To != ""
	told := false
	if h.Personal != nil {
		// An address that is both the server's and an administrator's gets
		// one message.
		var skip []Target
		if mail && h.Personal.ServerMailOn() {
			skip = append(skip, Target{Kind: KindEmail, Config: Config{To: strings.ToLower(h.Mailer.To)}})
		}
		if tg != nil {
			skip = append(skip, Target{Kind: KindTelegram, Config: Config{Token: tg.Token, Chat: tg.ChatID, Topic: tg.TopicID}})
		}
		told = h.Personal.deliver(h.Personal.AdminTargets(skip...), subject, body) > 0
	}
	if tg != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		text := subject
		if h.Host != "" {
			text = "[" + h.Host + "] " + subject
		}
		if body != "" {
			text += "\n\n" + body
		}
		if err := tg.SendOrGeneral(ctx, text); err != nil {
			log.Printf("notificare Telegram: %v", err)
		} else {
			told = true
		}
	}
	// Even when the administrators turned this address off, a message that
	// reached nobody else still goes there: it must not be lost.
	if mail && (!told || h.Personal == nil || h.Personal.ServerMailOn()) {
		if err := h.Mailer.Send(subject, body); err != nil {
			log.Printf("notificare e-mail: %v", err)
		}
	}
}
