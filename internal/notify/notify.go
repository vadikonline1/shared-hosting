// Package notify sends admin notifications through the local Exim on
// 127.0.0.1:25. Exim lets local programs write only to the administrator;
// the panel logs in with its key to write to anyone else.
package notify

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"os"
	"slices"
	"strings"
	"time"
)

type Mailer struct {
	Addr, From, To string
	// KeyFile holds the panel's login for the local Exim (mail.Dir.PanelKey).
	KeyFile string
}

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
	return m.deliver(to, msg)
}

// panelAuth is the mechanism of install/mail/exim.conf for the panel.
type panelAuth []byte

const panelMech = "X-HPANEL"

func (a panelAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return panelMech, a, nil }
func (a panelAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("răspuns SMTP neașteptat")
	}
	return nil, nil
}

// deliver is smtp.SendMail with the login of the panel, where the server
// offers it. Without it (Exim not set up by hpanel) the mail goes as before.
func (m *Mailer) deliver(to string, msg []byte) error {
	conn, err := net.DialTimeout("tcp", m.Addr, 30*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	host, _, _ := net.SplitHostPort(m.Addr)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return err
		}
	}
	// The key never leaves this machine.
	if ip := net.ParseIP(host); m.KeyFile != "" && ip != nil && ip.IsLoopback() {
		if _, mechs := c.Extension("AUTH"); slices.Contains(strings.Fields(mechs), panelMech) {
			key, err := os.ReadFile(m.KeyFile)
			if err != nil {
				return err
			}
			if err := c.Auth(panelAuth(key)); err != nil {
				return err
			}
		}
	}
	if err := c.Mail(m.From); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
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
