// Package captcha checks the login form with Cloudflare Turnstile or Google
// reCAPTCHA v2 ("I'm not a robot" checkbox). Keys come from panel Settings,
// or from the environment (RECAPTCHA_SITE_KEY, RECAPTCHA_SECRET,
// TURNSTILE_SITE_KEY, TURNSTILE_SECRET, e.g. /etc/hpanel/hpanel.env).
package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	Turnstile = "turnstile"
	Recaptcha = "recaptcha"
)

type Config struct {
	Kind    string // Turnstile, Recaptcha or "" (off)
	SiteKey string
	Secret  string
}

func (c Config) On() bool { return c.Kind != "" && c.SiteKey != "" && c.Secret != "" }

// Script is the widget's JavaScript, ResponseField the form field it fills.
func (c Config) Script() string {
	if c.Kind == Turnstile {
		return "https://challenges.cloudflare.com/turnstile/v0/api.js"
	}
	return "https://www.google.com/recaptcha/api.js"
}

func (c Config) WidgetClass() string {
	if c.Kind == Turnstile {
		return "cf-turnstile"
	}
	return "g-recaptcha"
}

func (c Config) ResponseField() string {
	if c.Kind == Turnstile {
		return "cf-turnstile-response"
	}
	return "g-recaptcha-response"
}

// CSP lists the origins the widget needs (scripts and its iframe).
func (c Config) CSP() string {
	if c.Kind == Turnstile {
		return "https://challenges.cloudflare.com"
	}
	return "https://www.google.com https://www.gstatic.com https://www.recaptcha.net"
}

// VerifyURLs can be replaced in tests.
var VerifyURLs = map[string]string{
	Turnstile: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
	Recaptcha: "https://www.google.com/recaptcha/api/siteverify",
}

var ErrFailed = errors.New("verificarea anti-robot a eșuat, încearcă din nou")

var client = &http.Client{Timeout: 10 * time.Second}

// Verify asks the provider whether token is a solved challenge.
func (c Config) Verify(ctx context.Context, token, remoteIP string) error {
	if !c.On() {
		return nil
	}
	if strings.TrimSpace(token) == "" || len(token) > 4096 {
		return ErrFailed
	}
	form := url.Values{"secret": {c.Secret}, "response": {token}}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, VerifyURLs[c.Kind], strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("verificare anti-robot indisponibilă: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		Success bool     `json:"success"`
		Codes   []string `json:"error-codes"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return fmt.Errorf("verificare anti-robot: %s", resp.Status)
	}
	if !out.Success {
		for _, code := range out.Codes {
			if strings.Contains(code, "secret") {
				// A wrong secret is the admin's problem, not the visitor's.
				return fmt.Errorf("cheia secretă captcha e greșită (%s)", code)
			}
		}
		return ErrFailed
	}
	return nil
}

// Resolve picks the configuration: a provider chosen in Settings, otherwise
// whichever provider has both keys (Turnstile first). get reads a setting
// and env an environment variable; settings win over the environment.
func Resolve(get func(string) string, env func(string) string) Config {
	pick := func(setting, envName string) string {
		if v := get(setting); v != "" {
			return v
		}
		return env(envName)
	}
	ts := Config{Kind: Turnstile, SiteKey: pick("turnstile_site_key", "TURNSTILE_SITE_KEY"), Secret: pick("turnstile_secret", "TURNSTILE_SECRET")}
	rc := Config{Kind: Recaptcha, SiteKey: pick("recaptcha_site_key", "RECAPTCHA_SITE_KEY"), Secret: pick("recaptcha_secret", "RECAPTCHA_SECRET")}
	switch get("captcha_provider") {
	case "off":
		return Config{}
	case Turnstile:
		return ts
	case Recaptcha:
		return rc
	}
	if ts.On() {
		return ts
	}
	if rc.On() {
		return rc
	}
	return Config{}
}
