package bots

import (
	"regexp"
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	for ua, want := range map[string]Bot{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)":                       {"ai", "GPTBot"},
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":                      {"ai", "ClaudeBot"},
		"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)":                                    {"ai", "meta-externalagent"},
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; bytespider; a@b.c)": {"ai", "Bytespider"},
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot":                    {"aisearch", "ChatGPT-User"},
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)":                                                           {"seo", "AhrefsBot"},
		"sqlmap/1.8 (https://sqlmap.org)":                                                                                                 {"bad", "sqlmap"},
		"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)":                                                 {"bad", "nmap scripting"},
		"Mozilla/4.5 (compatible; HTTrack 3.0x; Windows 98)":                                                                              {"bad", "HTTrack"},
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                                                        {},
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/140.0.0.0":  {},
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) (Applebot/0.1; +http://www.apple.com/)": {},
		"Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)":                                                                {},
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)":                                                       {},
		"WhatsApp/2.23.20.0": {}, "TelegramBot (like TwitterBot)": {}, "Twitterbot/1.0": {},
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0":           {},
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1": {},
		"Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0":                                                                  {},
		"Mozilla/5.0 (compatible; Let's Encrypt validation server; +https://www.letsencrypt.org)":                                                 {},
		"Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)":                                                                  {},
		"Stripe/1.0 (+https://stripe.com/docs/webhooks)":                                                                                          {},
		"curl/8.5.0": {}, "hpanel": {}, "hpanel-check": {}, "": {},
		// A site's own name in its own requests (wp-cron).
		"WordPress/6.9; https://hydra-shop.md": {},
	} {
		for range 2 { // the second answer is the remembered one
			if got := Match(ua); got != want {
				t.Errorf("%q: %+v, want %+v", ua, got, want)
			}
		}
	}
}

func TestSet(t *testing.T) {
	if _, ok := Parse(""); ok {
		t.Error("no choice read as one")
	}
	if s, ok := Parse(Set{}.String()); !ok || len(s) != 0 {
		t.Error("choosing nobody is lost")
	}
	if s, _ := Parse("ai,x\n}, seo,bad"); s.String() != "bad,ai" {
		t.Errorf("%q", s)
	}
	if s := Clean([]string{"seo", "bad"}).String(); s != "bad,seo" {
		t.Error(s)
	}
	if s := Default().String(); s != "bad,ai" {
		t.Error(s)
	}
}

func TestRules(t *testing.T) {
	if Rules(nil) != "" {
		t.Error("rules for nobody")
	}
	all := Rules(Clean([]string{"bad", "ai", "aisearch", "seo"}))
	if n := strings.Count(all, "[F,L]"); n != len(Kinds) {
		t.Error(n)
	}
	for _, l := range strings.Split(all, "\n") {
		f := strings.Fields(l)
		if want := map[string]int{"RewriteRule": 4}[f[0]]; want != 0 && len(f) != want || f[0] == "RewriteCond" && len(f) != 3 && !(len(f) == 4 && f[3] == "[NC]") {
			t.Errorf("a space inside a pattern: %s", l)
		}
	}
	seen := map[string]bool{}
	for _, k := range Kinds {
		regexp.MustCompile(Expr(k.Names))
		for _, n := range k.Names {
			if l := strings.ToLower(n); seen[l] {
				t.Errorf("%s twice", n)
			} else {
				seen[l] = true
			}
		}
	}
}
