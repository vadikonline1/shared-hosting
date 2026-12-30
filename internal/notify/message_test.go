package notify

import (
	"context"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMailMessage(t *testing.T) {
	m := &Mailer{From: "hpanel@panel.test.ro"}
	subject := "🚨 Atac asupra magazin.ro: mai multe adrese încearcă să ghicească parole, blocate"
	body := "A început la 30.12 11:00.\n\n• " + strings.Repeat("ș", 2000)
	raw := m.message("a@b.ro", subject, body)
	for i, l := range strings.Split(string(raw), "\r\n") {
		if len(l) > 998 {
			t.Errorf("line %d has %d bytes", i, len(l))
		}
		for _, c := range []byte(l) {
			if c >= 0x80 || c == '\n' {
				t.Fatalf("line %d: byte %#x", i, c)
			}
		}
	}
	got, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := new(mime.WordDecoder).DecodeHeader(got.Header.Get("Subject")); s != "[hpanel] "+subject {
		t.Errorf("subject %q", s)
	}
	b, _ := io.ReadAll(quotedprintable.NewReader(got.Body))
	if strings.ReplaceAll(string(b), "\r\n", "\n") != body+"\n" {
		t.Errorf("body changed")
	}
	if !strings.HasSuffix(got.Header.Get("Message-Id"), "@panel.test.ro>") || got.Header.Get("Mime-Version") != "1.0" {
		t.Errorf("headers: %v", got.Header)
	}
}

func TestTelegramLongText(t *testing.T) {
	var text string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		text = r.PostFormValue("text")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	tg := &Telegram{Token: "t", ChatID: "1", BaseURL: srv.URL}
	if err := tg.Send(context.Background(), "a"+strings.Repeat("ș", 5000)); err != nil {
		t.Fatal(err)
	}
	if n := utf8.RuneCountInString(text); !utf8.ValidString(text) || n != 4001 {
		t.Errorf("%d characters, valid: %v", n, utf8.ValidString(text))
	}
}
