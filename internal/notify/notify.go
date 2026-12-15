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
	if m == nil || m.Addr == "" || m.To == "" {
		return nil
	}
	for _, s := range []string{subject, m.From, m.To} {
		if strings.ContainsAny(s, "\r\n") {
			return fmt.Errorf("header invalid")
		}
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: [hpanel] %s\r\nDate: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		m.From, m.To, subject, time.Now().Format(time.RFC1123Z), body)
	return smtp.SendMail(m.Addr, nil, m.From, []string{m.To}, []byte(msg))
}
