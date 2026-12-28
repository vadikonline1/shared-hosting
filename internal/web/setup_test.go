package web

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/setup"
)

func TestSetupPage(t *testing.T) {
	var got []setup.Answers
	p := &SetupPage{Code: "ABCDE-FGHIJ", Done: make(chan struct{}), Save: func(a setup.Answers) error { got = append(got, a); return nil }}
	h, err := p.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(h)
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar = jar
	read := func(resp *http.Response, err error) (int, string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	form := url.Values{"hostname": {"panel.exemplu.ro"}, "email": {"tu@exemplu.ro"}, "password": {"parola-lunga-1"}, "password2": {"parola-lunga-1"}}

	if _, b := read(c.Get(ts.URL)); !strings.Contains(b, `name="cod"`) || strings.Contains(b, `name="password"`) {
		t.Error("fără cod se vede formularul")
	}
	if s, _ := read(c.PostForm(ts.URL+"/", form)); s != http.StatusForbidden || len(got) != 0 {
		t.Errorf("formular fără cod: %d", s)
	}
	if s, _ := read(c.Get(ts.URL + "/?cod=ABCDE-FGHIK")); s != http.StatusForbidden {
		t.Errorf("cod greșit: %d", s)
	}
	if s, b := read(c.Get(ts.URL + "/?cod=abcdefghij")); s != http.StatusOK || !strings.Contains(b, `name="password"`) {
		t.Errorf("cod corect: %d", s)
	}
	bad := url.Values{"hostname": {"panel.exemplu.ro"}, "email": {"tu@exemplu.ro"}, "password": {"parola-lunga-1"}, "password2": {"alta"}}
	if s, b := read(c.PostForm(ts.URL+"/", bad)); s != http.StatusUnprocessableEntity || !strings.Contains(b, "Parolele nu sunt la fel") || !strings.Contains(b, `value="panel.exemplu.ro"`) || strings.Contains(b, "parola-lunga-1") {
		t.Errorf("parole diferite: %d", s)
	}
	if s, b := read(c.PostForm(ts.URL+"/", form)); s != http.StatusOK || !strings.Contains(b, "https://panel.exemplu.ro") {
		t.Errorf("trimis: %d", s)
	}
	select {
	case <-p.Done:
	default:
		t.Error("Done nu e închis")
	}
	if s, _ := read(c.PostForm(ts.URL+"/", form)); s != http.StatusGone || len(got) != 1 {
		t.Errorf("a doua oară: %d, %d salvări", s, len(got))
	}
}
