package captcha

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVerify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch {
		case r.Form.Get("secret") != "sec":
			json.NewEncoder(w).Encode(map[string]any{"success": false, "error-codes": []string{"invalid-input-secret"}})
		case r.Form.Get("response") == "bun" && r.Form.Get("remoteip") == "1.2.3.4":
			json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			json.NewEncoder(w).Encode(map[string]any{"success": false, "error-codes": []string{"invalid-input-response"}})
		}
	}))
	defer srv.Close()
	VerifyURLs[Turnstile] = srv.URL
	c := Config{Kind: Turnstile, SiteKey: "site", Secret: "sec"}
	ctx := context.Background()
	if err := c.Verify(ctx, "bun", "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(ctx, "rau", "1.2.3.4"); err != ErrFailed {
		t.Fatalf("bad token: %v", err)
	}
	if err := c.Verify(ctx, "", "1.2.3.4"); err != ErrFailed {
		t.Fatalf("empty token: %v", err)
	}
	c.Secret = "gresit"
	if err := c.Verify(ctx, "bun", "1.2.3.4"); err == nil || err == ErrFailed {
		t.Fatalf("wrong secret not reported: %v", err)
	}
	if err := (Config{}).Verify(ctx, "", ""); err != nil {
		t.Fatal("off must accept")
	}
}

func TestResolve(t *testing.T) {
	settings := map[string]string{}
	env := map[string]string{"RECAPTCHA_SITE_KEY": "rs", "RECAPTCHA_SECRET": "rk"}
	get := func(k string) string { return settings[k] }
	gete := func(k string) string { return env[k] }
	if c := Resolve(get, gete); c.Kind != Recaptcha || c.SiteKey != "rs" {
		t.Fatalf("env recaptcha: %+v", c)
	}
	settings["turnstile_site_key"], settings["turnstile_secret"] = "ts", "tk"
	if c := Resolve(get, gete); c.Kind != Turnstile {
		t.Fatalf("turnstile preferred: %+v", c)
	}
	settings["captcha_provider"] = Recaptcha
	if c := Resolve(get, gete); c.Kind != Recaptcha {
		t.Fatalf("chosen provider: %+v", c)
	}
	settings["captcha_provider"] = "off"
	if Resolve(get, gete).On() {
		t.Fatal("off")
	}
}
