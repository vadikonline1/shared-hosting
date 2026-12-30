package web

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestMain(m *testing.M) {
	auth.Cost = bcrypt.MinCost // hashing would take most of the time, over 10 minutes with -race
	os.Exit(m.Run())
}

// TestAccessMatrix calls every panel route without a session, as a client on
// somebody else's site and, for POST, without the CSRF token. A new route is
// covered as soon as it is registered in server.go.
func TestAccessMatrix(t *testing.T) {
	e := newEnv(t)
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	mine := &store.Site{Domain: "al-meu.ro", Slug: "al_meu_ro", Kind: "static"}
	foreign := &store.Site{Domain: "strain.ro", Slug: "strain_ro", Kind: "static"}
	for _, s := range []*store.Site{mine, foreign} {
		if err := e.srv.Store.CreateSite(s); err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := auth.HashPassword("parola client 1")
	uid, err := e.srv.Store.CreateUser("client", hash, "client")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.SetUserSites(uid, []int64{mine.ID}); err != nil {
		t.Fatal(err)
	}
	noFollow := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	anon := &http.Client{CheckRedirect: noFollow}
	if code, _ := e.post("/login", url.Values{"username": {"client"}, "password": {"parola client 1"}}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	e.get("/account")
	csrf := e.csrf
	client := &http.Client{Jar: e.c.Jar, CheckRedirect: noFollow}
	call := func(c *http.Client, method, path string, form url.Values) int {
		var body io.Reader
		if method == "POST" {
			body = strings.NewReader(form.Encode())
		}
		req, _ := http.NewRequest(method, e.url+path, body)
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	routes := regexp.MustCompile(`authed\.HandleFunc\("(GET|POST) ([^"]+)", (adminOnly\()?`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 100 {
		t.Fatalf("only %d routes found", len(routes))
	}
	for _, m := range routes {
		method, path, admin := m[1], strings.ReplaceAll(m[2], "{$}", ""), m[3] != ""
		path = strings.ReplaceAll(path, "{id}", strconv.FormatInt(foreign.ID, 10))
		path = regexp.MustCompile(`\{\w+\}`).ReplaceAllString(path, "1")
		if got := call(anon, method, path, url.Values{}); got != http.StatusSeeOther {
			t.Errorf("%s %s without login: %d", method, path, got)
		}
		if path == "/logout" {
			continue
		}
		if method == "POST" {
			if got := call(client, method, path, url.Values{}); got != http.StatusForbidden {
				t.Errorf("%s without CSRF token: %d", path, got)
			}
		}
		if !admin && !strings.Contains(m[2], "{id}") {
			continue
		}
		got := call(client, method, path, url.Values{"csrf": {csrf}})
		if admin && got != http.StatusForbidden || !admin && got != http.StatusNotFound {
			t.Errorf("%s %s as client on a foreign site: %d", method, path, got)
		}
	}
}
