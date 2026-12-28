package notify

import (
	"context"
	"log"
	"time"
)

// Hub sends an event to every configured channel: the admin e-mail and,
// when set in Settings, Telegram.
type Hub struct {
	Mailer *Mailer
	// Telegram returns the current bot settings (read from Settings on
	// every send, so changes apply at once). Nil: no Telegram.
	Telegram func() *Telegram
	// Host names the server in messages.
	Host string
}

// Notify sends subject and body. Errors are logged, never returned: a
// notification must not break what triggered it.
func (h *Hub) Notify(subject, body string) {
	if h == nil {
		return
	}
	if h.Mailer != nil {
		if err := h.Mailer.Send(subject, body); err != nil {
			log.Printf("notificare e-mail: %v", err)
		}
	}
	if h.Telegram != nil {
		if t := h.Telegram(); t.On() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			text := subject
			if h.Host != "" {
				text = "[" + h.Host + "] " + subject
			}
			if body != "" {
				text += "\n\n" + body
			}
			if err := t.SendOrGeneral(ctx, text); err != nil {
				log.Printf("notificare Telegram: %v", err)
			}
		}
	}
}
