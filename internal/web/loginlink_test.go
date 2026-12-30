package web

import (
	"bufio"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/notify"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// fakeSMTP accepts messages on loopback and sends their bodies to out.
func fakeSMTP(t *testing.T) (string, chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := make(chan string, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := func(s string) { c.Write([]byte(s + "\r\n")) }
				w("220 fake")
				var data strings.Builder
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if line == ".\r\n" {
							inData = false
							// As a mail program shows it.
							head, body, _ := strings.Cut(data.String(), "\r\n\r\n")
							text, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
							out <- head + "\r\n\r\n" + string(text)
							w("250 ok")
							continue
						}
						data.WriteString(line)
						continue
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						w("250 fake")
					case cmd == "DATA":
						inData = true
						w("354 go")
					case cmd == "QUIT":
						w("221 bye")
						return
					default:
						w("250 ok")
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), out
}

var linkRe = regexp.MustCompile(`https://([^/\s]+)/login/link\?t=([A-Za-z0-9_\-%=]+)`)

func TestEmailLoginLink(t *testing.T) {
	e := newEnv(t)
	addr, mails := fakeSMTP(t)
	e.srv.Mailer = &notify.Mailer{Addr: addr, From: "hpanel@panel.host.ro"}
	e.login()
	e.get("/users")
	if code, _ := e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-lunga-123"}, "role": {"client"}, "email": {"Ion@Exemplu.ro"}}); code != 200 {
		t.Fatalf("create user: %d", code)
	}
	u, err := e.srv.Store.UserByName("ion")
	if err != nil || u.Email != "ion@exemplu.ro" {
		t.Fatalf("email not saved: %+v %v", u, err)
	}

	// A fresh browser.
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	post := func(p string, v url.Values, host string) (int, string) {
		req, _ := http.NewRequest("POST", e.url+p, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if host != "" {
			req.Host = host
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := new(strings.Builder)
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, b.String()
	}

	// Client with an e-mail: password login refused.
	if _, body := post("/login", url.Values{"username": {"ion"}, "password": {"parola-lunga-123"}}, ""); !strings.Contains(body, "link pe e-mail") {
		t.Fatal("client logged in with a password")
	}
	// Unknown address: same answer, no mail.
	if _, body := post("/login/email", url.Values{"email": {"nimeni@x.ro"}}, ""); !strings.Contains(body, "Verifică e-mailul") {
		t.Fatal("unknown address answered differently")
	}
	// Link request with a forged Host: the link still points at the panel.
	if _, body := post("/login/email", url.Values{"email": {"ION@exemplu.ro"}}, "evil.example"); !strings.Contains(body, "Verifică e-mailul") {
		t.Fatal("link request failed")
	}
	msg := <-mails
	m := linkRe.FindStringSubmatch(msg)
	if m == nil || m[1] != "panel.host.ro" {
		t.Fatalf("link: %q", msg)
	}
	tok, _ := url.QueryUnescape(m[2])
	select {
	case extra := <-mails:
		t.Fatalf("mail for an unknown address: %q", extra)
	default:
	}
	// The GET only shows a button (mail scanners must not use the link).
	resp, _ := c.Get(e.url + "/login/link?t=" + url.QueryEscape(tok))
	resp.Body.Close()
	if code, body := post("/login/link", url.Values{"t": {tok}}, ""); code != 200 || !strings.Contains(body, "ion") {
		t.Fatalf("link login: %d", code)
	}
	// Single use.
	jar2, _ := cookiejar.New(nil)
	c.Jar = jar2
	if code, _ := post("/login/link", url.Values{"t": {tok}}, ""); code != http.StatusUnauthorized {
		t.Fatalf("link reused: %d", code)
	}
	// Admins keep password login even with an e-mail.
	if err := e.srv.Store.SetEmail(1, "admin@x.ro"); err != nil {
		t.Fatal(err)
	}
	if code, _ := post("/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}}, ""); code != 200 {
		t.Fatalf("admin password login: %d", code)
	}
	// Two users cannot share an address.
	if err := e.srv.Store.SetEmail(1, "ion@exemplu.ro"); err == nil {
		t.Fatal("duplicate e-mail accepted")
	}
	_ = store.RoleClient
	_ = auth.LinkTTL
}

func TestLinkRateLimit(t *testing.T) {
	e := newEnv(t)
	id, _ := e.srv.Store.CreateUser("ana", "x", store.RoleClient)
	e.srv.Store.SetEmail(id, "ana@x.ro")
	for i := 0; i < 3; i++ {
		if _, tok, err := e.srv.Auth.RequestLink("192.0.2.1", "ana@x.ro"); err != nil || tok == "" {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, _, err := e.srv.Auth.RequestLink("192.0.2.2", "ana@x.ro"); err == nil {
		t.Fatal("4th link in 15 minutes allowed")
	}
}
