package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLogsPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"edoc.md"}, "kind": {"php"}})
	dir := filepath.Join(e.root, "edoc.md", "logs")
	var b strings.Builder
	for i := 1; i <= 100_000; i++ {
		fmt.Fprintf(&b, "GET /page-%06d <b>\n", i)
	}
	os.WriteFile(filepath.Join(dir, "access.log"), []byte(b.String()), 0o644)

	for q, first := range map[string]int{"": 99_901, "?n=300": 99_701, "?n=500": 99_501, "?n=100000": 99_901, "?n=x": 99_901} {
		_, body := e.get("/sites/1/logs" + q)
		if !strings.Contains(body, fmt.Sprintf("page-%06d &lt;b&gt;", first)) || strings.Contains(body, fmt.Sprintf("page-%06d ", first-1)) ||
			!strings.Contains(body, "page-100000") || !strings.Contains(body, "/sites/1/logs/download?f=access.log") {
			t.Errorf("%q: wrong lines", q)
		}
	}
	if code, body := e.get("/sites/1/logs/download?f=access.log"); code != 200 || body != b.String() {
		t.Fatalf("download: %d, %d bytes", code, len(body))
	}
	for _, f := range []string{"../../../panel.db", "../public_html/index.html", "x.log", "", "app"} {
		if code, _ := e.get("/sites/1/logs/download?f=" + url.QueryEscape(f)); code != 404 {
			t.Errorf("%q: %d", f, code)
		}
	}

	// PHP's own errors go to a file of the site, which its page shows.
	if c := e.conff("vhosts/site_edoc_md.conf"); !strings.Contains(c, `php_value error_log "`+filepath.Join(dir, "php-error.log")+`"`) {
		t.Fatal("PHP errors stay in the server's log")
	}
	os.WriteFile(filepath.Join(dir, "php-error.log"), []byte("PHP Fatal error:  Uncaught Error\n"), 0o644)
	if _, body := e.get("/sites/1/logs"); !strings.Contains(body, "Uncaught Error") || !strings.Contains(body, "f=php-error.log") {
		t.Fatal("PHP errors not shown")
	}
	e.post("/sites", url.Values{"domain": {"html.md"}, "kind": {"static"}})
	if _, body := e.get("/sites/2/logs"); strings.Contains(body, "php-error.log") {
		t.Fatal("PHP errors on a static site")
	}

	// The first round only remembers the day; the next day makes an archive.
	m, now := e.srv.Sites, time.Now()
	m.RotateLogs(context.Background(), now)
	if _, err := os.Stat(filepath.Join(dir, "access.log")); err != nil {
		t.Fatal("rotated at once")
	}
	m.RotateLogs(context.Background(), now.AddDate(0, 0, 1))
	arch := "access.log." + now.Format("2006_01_02")
	_, body := e.get("/sites/1/logs")
	if !strings.Contains(body, "f="+arch) || !strings.Contains(body, "page-100000") {
		t.Fatal("no archive, or the page is empty after midnight")
	}
	os.WriteFile(filepath.Join(dir, "access.log"), []byte("new day\n"), 0o644)
	m.RotateLogs(context.Background(), now.AddDate(0, 0, 2)) // newer archive: the first is compressed
	if code, body := e.get("/sites/1/logs/download?f=" + arch + ".gz"); code != 200 || body != b.String() {
		t.Fatalf("archive: %d, %d bytes", code, len(body))
	}

	// Settings reach the web server.
	if _, body := e.post("/settings", url.Values{"section": {"logs"}, "logs_mb": {"7"}, "logs_days": {"14"}}); !strings.Contains(body, "din listă") {
		t.Fatal("bad size accepted")
	}
	e.post("/settings", url.Values{"section": {"logs"}, "logs_mb": {"20"}, "logs_days": {"14"}})
	if mb, days := m.LogPolicy(); mb != 20 || days != 14 {
		t.Fatal(mb, days)
	}
	m.OLS.Logs = m.LogPolicy
	if err := m.Apply(); err != nil {
		t.Fatal(err)
	}
	if c := e.conff("vhosts/site_edoc_md.conf"); strings.Count(c, "rollingSize             20M") != 2 || !strings.Contains(c, "keepDays                14") {
		t.Fatal(c)
	}
}

func TestLogsLive(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"edoc.md"}, "kind": {"php"}})
	dir := filepath.Join(e.root, "edoc.md", "logs")
	write := func(name, text string) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(text)
		f.Close()
	}
	type card struct {
		Text, Pos, Size string
		Reset           bool
	}
	ask := func(q string) map[string]card {
		t.Helper()
		code, body := e.get("/sites/1/logs/live?" + q)
		var m map[string]card
		if err := json.Unmarshal([]byte(body), &m); code != 200 || err != nil {
			t.Fatal(code, body, err)
		}
		return m
	}
	write("access.log", "one <b>\n")
	_, page := e.get("/sites/1/logs")
	m := regexp.MustCompile(`data-log="access" data-pos="([^"]+)"`).FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, `data-live="/sites/1/logs/live?host=edoc.md&amp;n=100"`) {
		t.Fatal("the page doesn't follow its logs")
	}
	q := "host=edoc.md&n=100&access=" + m[1]
	if got := ask(q); len(got) != 1 || got["access"].Text != "" || got["access"].Pos != m[1] {
		t.Fatalf("nothing new: %+v", got)
	}
	write("access.log", "two\n")
	write("error.log", "other\n")
	if got := ask(q)["access"]; got.Text != "two" || got.Reset || got.Size != "12 B" {
		t.Fatalf("%+v", got)
	}
	if _, body := e.as().get("/sites/1/logs/live?access="); strings.Contains(body, "two") {
		t.Fatal("open without a login")
	}

	e.post("/sites", url.Values{"domain": {"app.md"}, "kind": {"docker"}, "image": {"nginx:1"}, "container_port": {"80"}})
	got := ask("access=")
	if _, ok := got["app"]; ok {
		t.Fatal("not asked for")
	}
	code, body := e.get("/sites/2/logs/live?app=")
	var a map[string]card
	if json.Unmarshal([]byte(body), &a); code != 200 || !a["app"].Reset || !strings.Contains(a["app"].Text, "ascult") {
		t.Fatal(code, body)
	}
	if _, body := e.get("/sites/2/logs/live?app=" + a["app"].Pos); strings.Contains(body, "ascult") {
		t.Fatal("unchanged lines sent again")
	}
}
