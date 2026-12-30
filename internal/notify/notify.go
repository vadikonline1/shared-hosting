// Package notify sends admin notifications through the local Exim on
// 127.0.0.1:25. No authentication is needed on loopback.
package notify

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"mime"
	"mime/quotedprintable"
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
	msg := m.message(to, subject, body)
	return smtp.SendMail(m.Addr, nil, m.From, []string{to}, msg)
}

// message builds the mail. Subjects have diacritics and emoji: headers must
// be ASCII, or servers without SMTPUTF8 may mangle or refuse them. Quoted-
// printable also keeps long lines within what SMTP allows.
func (m *Mailer) message(to, subject, body string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\n", m.From, to,
		mime.QEncoding.Encode("utf-8", "[hpanel] "+subject), time.Now().Format(time.RFC1123Z))
	_, domain, _ := strings.Cut(m.From, "@")
	if domain == "" {
		domain = "localhost"
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id) // crypto/rand never fails
	fmt.Fprintf(&b, "Message-ID: <%x@%s>\r\nMIME-Version: 1.0\r\n", id, domain)
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(body + "\r\n"))
	_ = w.Close()
	return b.Bytes()
}
