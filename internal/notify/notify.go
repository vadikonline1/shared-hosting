// Package notify sends admin notifications through the local Exim on
// 127.0.0.1:25. No authentication is needed on loopback.
package notify

import (
	"fmt"
	"net/smtp"
	"strings"
	"time"
)

type Mailer struct{ Addr, From, To string }

func (m *Mailer) Send(subject, body string) error {
	if m == nil {
		return nil
	}
	return m.SendTo(m.To, subject, body)
}

// SendTo mails one recipient (e.g. a login link to a user).
func (m *Mailer) SendTo(to, subject, body string) error {
	if m == nil || m.Addr == "" || to == "" {
		return nil
	}
	for _, s := range []string{subject, m.From, to} {
		if strings.ContainsAny(s, "\r\n") {
			return fmt.Errorf("header invalid")
		}
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: [hpanel] %s\r\nDate: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		m.From, to, subject, time.Now().Format(time.RFC1123Z), body)
	return smtp.SendMail(m.Addr, nil, m.From, []string{to}, []byte(msg))
}
