package web

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/notify"
)

func TestMailboxOptionsAndLoginMail(t *testing.T) {
	e := newEnv(t)
	addr, mails := fakeSMTP(t)
	e.srv.Mailer = &notify.Mailer{Addr: addr, From: "hpanel@panel.host.ro"}
	e.login()
	e.get("/sites")
	e.post("/sites", url.Values{"domain": {"posta.ro"}, "kind": {"static"}})
	e.post("/sites/1/mail/enable", url.Values{})
	_, body := e.get("/sites/1")
	if !strings.Contains(body, "<code>mail.posta.ro</code> port 993") || strings.Contains(body, "<code>panel.host.ro</code> port") {
		t.Fatal("settings are not the site's")
	}
	pw := regexp.MustCompile(`id="mb-pass"[^>]*value="((?:\w{4}-){3}\w{4})"`).FindStringSubmatch(body)
	if pw == nil {
		t.Fatal("no generated password")
	}
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(e.mailDir, n)); return string(b) }
	add := func(v url.Values) string {
		v.Set("password", pw[1])
		_, body := e.post("/sites/1/mail/mailbox", v)
		return body
	}

	// Errors leave no mailbox behind.
	for name, v := range map[string]url.Values{
		"adresă invalidă":     {"local": {"ana"}, "send_to": {"nu e adresa"}},
		"la altă adresă":      {"local": {"Ana"}, "send_to": {"ana@posta.ro"}},
		"chiar adresa":        {"local": {"ana"}, "forward": {"ana@posta.ro"}},
		"BCC: adresă invalid": {"local": {"ana"}, "bcc": {"|/bin/sh"}},
		"cel mult 10":         {"local": {"ana"}, "cc": {"a@b.ro b@b.ro c@b.ro d@b.ro e@b.ro f@b.ro g@b.ro h@b.ro i@b.ro j@b.ro k@b.ro"}},
	} {
		if body := add(v); !strings.Contains(body, name) || read("mailboxes") != "" {
			t.Errorf("%s: not refused", name)
		}
	}
	body = add(url.Values{"local": {"ana"}, "kind": {"full"}, "forward": {"x@y.ro; z@y.ro"}, "cc": {"c@y.ro"}, "bcc": {"b@y.ro"}, "send_to": {"Ana@Gmail.com"}})
	if !strings.Contains(body, "au fost trimise la ana@gmail.com") || strings.Contains(strings.Split(body, "<main")[0], pw[1]) {
		t.Fatalf("create: %s", body)
	}
	m := <-mails
	for _, want := range []string{"To: ana@gmail.com", "Utilizator: ana@posta.ro", "Parolă: " + pw[1], "Server: mail.posta.ro", "Port: 993", "Port: 995", "587 cu STARTTLS"} {
		if !strings.Contains(m, want) {
			t.Errorf("mail lacks %q:\n%s", want, m)
		}
	}
	if strings.Contains(m, "Server: panel.host.ro") {
		t.Error("the mail names the hosting's server")
	}
	if read("aliases") != "ana@posta.ro: ana@posta.ro, x@y.ro, z@y.ro\n" || read("copies_cc") != "ana@posta.ro: c@y.ro\n" || read("copies_bcc") != "ana@posta.ro: b@y.ro\n" {
		t.Fatalf("aliases %q cc %q bcc %q", read("aliases"), read("copies_cc"), read("copies_bcc"))
	}

	// Send only: can log in, but nothing is delivered to it.
	add(url.Values{"local": {"noreply"}, "kind": {"sendonly"}, "forward": {"x@y.ro"}, "send_to": {"ion@y.ro"}})
	if m := <-mails; strings.Contains(m, "IMAP") || !strings.Contains(m, "doar trimite") {
		t.Errorf("send only mail:\n%s", m)
	}
	if read("sendonly") != "noreply@posta.ro:\n" || strings.Contains(read("mailboxes")+read("aliases"), "noreply") || !strings.Contains(read("passwd"), "noreply@posta.ro:") {
		t.Fatal("send only mailbox")
	}

	// Settings don't touch the password; the instructions alone don't either.
	hash := func() string { b, _ := e.srv.Store.Mailbox(1, 1); return b.Hash }
	was := hash()
	e.post("/sites/1/mail/mailbox/1/update", url.Values{"kind": {"full"}, "forward": {"x@y.ro"}, "drop": {"1"}})
	e.post("/sites/1/mail/mailbox/1/password", url.Values{"kind": {"info"}, "password": {"alta-parola-1"}, "send_to": {"ion@y.ro"}})
	if m := <-mails; strings.Contains(m, "alta-parola") || !strings.Contains(m, "cea pe care o ai deja") {
		t.Errorf("instructions:\n%s", m)
	}
	if hash() != was || read("copies_cc") != "" || !strings.HasPrefix(read("aliases"), "ana@posta.ro: x@y.ro\n") {
		t.Fatal("update")
	}
	e.post("/sites/1/mail/mailbox/1/password", url.Values{"kind": {"password"}, "password": {"alta-parola-1"}})
	if !mail.CheckPassword(hash(), "alta-parola-1") {
		t.Fatal("password not changed")
	}

	// The mailbox stays when the mail cannot be sent, and the panel says so.
	e.srv.Mailer = &notify.Mailer{Addr: "127.0.0.1:1", From: "hpanel@panel.host.ro"}
	if body := add(url.Values{"local": {"dan"}, "send_to": {"ion@y.ro"}}); !strings.Contains(body, "NU au fost trimise") || !strings.Contains(read("mailboxes"), "dan@posta.ro") {
		t.Fatal("failure not told")
	}

	e.post("/sites/1/mail/alias", url.Values{"local": {"info"}, "dest": {"a@b.ro"}})
	e.post("/sites/1/mail/alias/1/update", url.Values{"dest": {"c@d.ro\ne@f.ro"}})
	if !strings.Contains(read("aliases"), "info@posta.ro: c@d.ro, e@f.ro\n") {
		t.Fatalf("alias: %q", read("aliases"))
	}

	var n int
	if a, err := e.srv.Store.Audit(100); err == nil {
		for _, x := range a {
			if strings.Contains(x.Action, pw[1]) || strings.Contains(x.Action, "alta-parola") {
				n++
			}
		}
	}
	if n > 0 {
		t.Fatal("password in the audit log")
	}
}
