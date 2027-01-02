package notify

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSMTP answers one mail and returns the commands it got.
func fakeSMTP(t *testing.T, ehlo string) (addr string, got chan []string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(c, "220 x\r\n")
		var cmds []string
		for sc, data := bufio.NewScanner(c), false; sc.Scan(); {
			l := sc.Text()
			switch {
			case data && l == ".":
				data = false
				fmt.Fprint(c, "250 ok\r\n")
			case data:
			case strings.HasPrefix(l, "EHLO"):
				fmt.Fprint(c, ehlo)
			case l == "DATA":
				data = true
				fmt.Fprint(c, "354 go\r\n")
			case l == "QUIT":
				fmt.Fprint(c, "221 bye\r\n")
				got <- cmds
				return
			case strings.HasPrefix(l, "AUTH"):
				cmds = append(cmds, l)
				fmt.Fprint(c, "235 ok\r\n")
			default:
				cmds = append(cmds, l)
				fmt.Fprint(c, "250 ok\r\n")
			}
		}
	}()
	return ln.Addr().String(), got
}

func TestMailerLogin(t *testing.T) {
	key := filepath.Join(t.TempDir(), "panel_key")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name, ehlo string
		auth       bool
	}{
		{"hpanel's Exim", "250-x\r\n250 AUTH PLAIN LOGIN X-HPANEL\r\n", true},
		{"another server", "250-x\r\n250 AUTH PLAIN LOGIN\r\n", false},
		{"no login", "250 x\r\n", false},
	} {
		addr, got := fakeSMTP(t, x.ehlo)
		m := &Mailer{Addr: addr, From: "hpanel@host.ro", KeyFile: key}
		if err := m.SendTo("client@ex.ro", "Test", "x"); err != nil {
			t.Fatalf("%s: %v", x.name, err)
		}
		cmds := strings.Join(<-got, "\n")
		if strings.Contains(cmds, "AUTH X-HPANEL "+base64.StdEncoding.EncodeToString([]byte("secret"))) != x.auth || !strings.Contains(cmds, "RCPT TO:<client@ex.ro>") {
			t.Fatalf("%s: %s", x.name, cmds)
		}
	}
}

// Against a real Exim set up by setup-mail.sh, by hand.
func TestMailerRealExim(t *testing.T) {
	to := os.Getenv("HPANEL_EXIM_TO")
	if to == "" {
		t.Skip("HPANEL_EXIM_TO")
	}
	m := &Mailer{Addr: "127.0.0.1:25", From: "hpanel@panel.host.ro", KeyFile: "/var/lib/hpanel-mail/panel_key"}
	if err := m.SendTo(to, "Test", "x"); err != nil {
		t.Fatal(err)
	}
	m.KeyFile = ""
	if err := m.SendTo(to, "Test", "x"); err == nil {
		t.Fatal("sent without the login")
	}
}
