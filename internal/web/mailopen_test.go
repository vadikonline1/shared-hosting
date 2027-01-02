package web

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/mail"
)

func TestOpenMailbox(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.get("/sites")
	e.post("/sites", url.Values{"domain": {"posta.ro"}, "kind": {"static"}})
	e.post("/sites/1/mail/enable", url.Values{})
	for _, n := range []string{"ana", "ion"} {
		e.post("/sites/1/mail/mailbox", url.Values{"local": {n}, "password": {"parola-foarte-lunga"}})
	}
	const open = `action="/sites/1/mail/mailbox/1/open" target="_blank"`
	if _, body := e.get("/sites/1"); strings.Contains(body, open) {
		t.Error("button without a webmail")
	}
	if _, body := e.post("/sites/1/mail/mailbox/1/open", url.Values{}); !strings.Contains(body, "webmailul nu e instalat") {
		t.Error("opened without a webmail")
	}
	e.srv.Sites.OLS.WebmailRoot, e.srv.Sites.OLS.WebmailUser = "/opt/hpanel/webmail", "hpwebmail"
	if _, body := e.get("/sites/1"); !strings.Contains(body, open) {
		t.Fatal("no button")
	}

	file := func() string { b, _ := os.ReadFile(filepath.Join(e.mailDir, "webmail")); return string(b) }
	passRe := regexp.MustCompile(`name="pass" value="(hp1-[\w-]{43})"`)
	openBox := func(id string) string {
		t.Helper()
		resp, err := e.c.PostForm(e.url+"/sites/1/mail/mailbox/"+id+"/open", url.Values{"csrf": {e.csrf}})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		m := passRe.FindStringSubmatch(string(b))
		if resp.StatusCode != http.StatusOK || m == nil || !strings.Contains(string(b), `action="https://webmail.panel.host.ro/hpanel-open.php"`) {
			t.Fatalf("open: %d %s", resp.StatusCode, b)
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action https://webmail.panel.host.ro;") || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("headers: %v", resp.Header)
		}
		return m[1]
	}
	ana, ion := openBox("1"), openBox("2")
	if ana == ion || openBox("1") != ana {
		t.Error("each mailbox has its password, kept when opened again")
	}
	lines := strings.Split(strings.TrimSpace(file()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "ana@posta.ro:$6$") || strings.Contains(file(), ana) {
		t.Fatalf("file: %q", file())
	}
	for _, l := range lines {
		if !strings.HasSuffix(l, "::::::allow_nets=127.0.0.1/32") {
			t.Errorf("not limited to this server: %q", l)
		}
	}
	if !mail.CheckPassword(strings.Split(lines[0], ":")[1], ana) {
		t.Error("hash of another password")
	}

	// Other changes leave it; a new password or a deletion ends it.
	e.post("/sites/1/mail/mailbox/1/update", url.Values{"quota_mb": {"100"}})
	if !strings.Contains(file(), "ana@posta.ro:") {
		t.Error("ended by another change")
	}
	e.post("/sites/1/mail/mailbox/1/password", url.Values{"kind": {"password"}, "password": {"alta-parola-lunga"}})
	if got := file(); strings.Contains(got, "ana@") || !strings.Contains(got, "ion@") {
		t.Errorf("after a new password: %q", got)
	}
	if openBox("1") == ana {
		t.Error("old temporary password given again")
	}
	e.post("/sites/1/mail/mailbox/2/delete", url.Values{})
	if got := file(); strings.Contains(got, "ion@") {
		t.Errorf("after the deletion: %q", got)
	}
	if _, body := e.post("/sites/1/mail/mailbox/2/open", url.Values{}); passRe.MatchString(body) {
		t.Error("opened a deleted mailbox")
	}
}
