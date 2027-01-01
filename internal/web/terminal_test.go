package web

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/vadikonline1/shared-hosting/internal/siteusers"
	"github.com/vadikonline1/shared-hosting/internal/term"
)

// fakeTermd plays hpanel-term: it answers "ok" and echoes data frames
// back with a prefix.
func fakeTermd(t *testing.T, sock string, got chan<- term.Request) {
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				line, _ := r.ReadString('\n')
				var req term.Request
				json.Unmarshal([]byte(line), &req)
				got <- req
				c.Write([]byte("ok\n"))
				for {
					typ, p, err := term.ReadFrame(r)
					if err != nil {
						return
					}
					if typ == term.FrameData {
						c.Write(append([]byte("echo:"), p...))
					}
				}
			}()
		}
	}()
}

func TestTerminal(t *testing.T) {
	e := newEnv(t)
	e.login()
	spool := filepath.Join(t.TempDir(), "siteusers")
	os.MkdirAll(spool, 0o700)
	e.srv.Sites.SiteUsers = &siteusers.Client{Spool: spool, Result: filepath.Join(filepath.Dir(spool), "r.json"), Root: e.root, Wait: 5 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var seen []siteusers.Request
	go fakeRoot(ctx, spool, e.root, &seen)
	e.post("/sites", url_("domain", "term.ro", "kind", "php"))

	dir, _ := os.MkdirTemp("", "ht")
	defer os.RemoveAll(dir)
	e.srv.TermSocket = filepath.Join(dir, "t.sock")
	wsURL := "ws" + strings.TrimPrefix(e.url, "http") + "/ws/terminal/1"

	// Service not running: the page says so, the WebSocket is refused.
	if _, body := e.get("/sites/1/terminal"); !strings.Contains(body, "nu rulează") {
		t.Fatalf("page without service:\n%s", body)
	}
	if _, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: e.c}); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ws without service: %v %v", err, resp)
	}

	got := make(chan term.Request, 4)
	fakeTermd(t, e.srv.TermSocket, got)
	code, body := e.get("/sites/1/terminal")
	if code != 200 || !strings.Contains(body, `data-ws="/ws/terminal/1"`) || !strings.Contains(body, "hp_term_ro") {
		t.Fatalf("page %d:\n%s", code, body)
	}

	// Another site's origin can't open the terminal.
	h := http.Header{"Origin": {"https://evil.example"}}
	if _, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: e.c, HTTPHeader: h}); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin ws: %v", err)
	}
	// Without the session cookie: no terminal.
	if _, _, err := websocket.Dial(ctx, wsURL, nil); err == nil {
		t.Fatal("ws without login")
	}

	c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: e.c})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	select {
	case req := <-got:
		if req.Domain != "term.ro" || req.Slug != "term_ro" {
			t.Fatalf("request %+v", req)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no session request")
	}
	if err := c.Write(ctx, websocket.MessageText, []byte("dls\r")); err != nil {
		t.Fatal(err)
	}
	rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
	defer rcancel()
	_, msg, err := c.Read(rctx)
	if err != nil || string(msg) != "echo:ls\r" {
		t.Fatalf("echo %q %v", msg, err)
	}
}
