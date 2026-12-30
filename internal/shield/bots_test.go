package shield

import (
	"fmt"
	"testing"
	"time"
)

func TestBotsSeen(t *testing.T) {
	e, _ := newEngine(t)
	line := func(ip string, status int, vhost, path, ua string) {
		e.webLine(fmt.Sprintf(`"%s|%d|%s|GET %s HTTP/1.1|%s|"`, ip, status, vhost, path, ua))
	}
	const gpt = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"
	// Refused on every page it knows: counted, but not taken for a scan.
	for i := range 200 {
		line("203.0.113.7", 403, "site_a_ro-h3", fmt.Sprintf("/p/%d", i), gpt)
	}
	line("203.0.113.7", 200, "site_b_ro", "/", gpt)
	line("203.0.113.7", 200, "hpanel", "/", gpt)
	line("203.0.113.8", 200, "site_a_ro", "/", "Mozilla/5.0 Firefox/145.0")
	if b, _ := e.Store.IPBanOf("203.0.113.7"); b != nil {
		t.Fatalf("banned: %+v", b)
	}
	e.saveBots()
	e.saveBots()
	got, err := e.Store.BotSums("", time.Time{})
	if err != nil || len(got) != 1 || got[0].Bot != "GPTBot" || got[0].Hits != 201 || got[0].Refused != 200 || got[0].Sites != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	// Pages that do not exist are still a scan, whatever the name.
	for i := range 200 {
		line("203.0.113.9", 404, "site_a_ro", fmt.Sprintf("/x/%d", i), gpt)
	}
	if b, _ := e.Store.IPBanOf("203.0.113.9"); b == nil {
		t.Fatal("a scan under a robot's name is not blocked")
	}
}
