package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/captcha"
)

func TestLoginCaptcha(t *testing.T) {
	var gotSecret, gotToken string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		gotSecret, gotToken = r.FormValue("secret"), r.FormValue("response")
		ok := gotToken == "good-token"
		json.NewEncoder(w).Encode(map[string]any{"success": ok})
	}))
	defer fake.Close()
	old := captcha.VerifyURLs
	captcha.VerifyURLs = map[string]string{captcha.Turnstile: fake.URL, captcha.Recaptcha: fake.URL}
	defer func() { captcha.VerifyURLs = old }()

	e := newEnv(t)
	env := map[string]string{"TURNSTILE_SITE_KEY": "0x4AAAsite", "TURNSTILE_SECRET": "0x4AAAsecret"}
	e.srv.Getenv = func(k string) string { return env[k] }

	resp, err := e.c.Get(e.url + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "https://challenges.cloudflare.com") {
		t.Fatalf("CSP does not allow Turnstile: %q", csp)
	}
	_, body := e.get("/login")
	if !strings.Contains(body, `class="cf-turnstile"`) || !strings.Contains(body, `data-sitekey="0x4AAAsite"`) {
		t.Fatal("login page has no Turnstile widget")
	}

	// Missing or bad token: refused before the password is checked.
	creds := url.Values{"username": {"admin"}, "password": {"correct horse battery"}}
	if code, _ := e.post("/login", creds); code != http.StatusUnauthorized {
		t.Fatalf("login without captcha: %d", code)
	}
	creds.Set("cf-turnstile-response", "bad")
	if code, _ := e.post("/login", creds); code != http.StatusUnauthorized || gotSecret != "0x4AAAsecret" {
		t.Fatalf("login with bad captcha: %d (secret %q)", code, gotSecret)
	}
	creds.Set("cf-turnstile-response", "good-token")
	if code, body := e.post("/login", creds); code != 200 || !strings.Contains(body, "Site nou") {
		t.Fatalf("login with captcha failed: %d", code)
	}

	// Settings: switch to reCAPTCHA; an empty secret field keeps the stored one.
	if code, _ := e.post("/settings", url.Values{"section": {"captcha"}, "provider": {"recaptcha"},
		"recaptcha_site_key": {"6Lsite"}, "recaptcha_secret": {"6Lsecret"}}); code != 200 {
		t.Fatalf("save captcha: %d", code)
	}
	if code, _ := e.post("/settings", url.Values{"section": {"captcha"}, "provider": {"recaptcha"},
		"recaptcha_site_key": {"6Lsite2"}}); code != 200 {
		t.Fatalf("save captcha again: %d", code)
	}
	if c := e.srv.captcha(); c.Kind != captcha.Recaptcha || c.SiteKey != "6Lsite2" || c.Secret != "6Lsecret" {
		t.Fatalf("captcha config: %+v", c)
	}
	if code, _ := e.post("/settings", url.Values{"section": {"captcha"}, "provider": {"bogus"}}); code == 200 && e.srv.captcha().Kind != captcha.Recaptcha {
		t.Fatal("unknown provider accepted")
	}
	if code, _ := e.post("/settings", url.Values{"section": {"captcha"}, "provider": {"recaptcha"},
		"recaptcha_site_key": {`"><script>`}}); code == 200 && e.srv.captcha().SiteKey != "6Lsite2" {
		t.Fatal("bad key accepted")
	}
	// "off" wins over keys in the environment.
	e.post("/settings", url.Values{"section": {"captcha"}, "provider": {"off"}})
	if e.srv.captcha().On() {
		t.Fatal("captcha still on after off")
	}
}
