package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeToolDB struct {
	fakeDB
	tools, toolDrops []string
	pass             map[string]string
}

func (f *fakeToolDB) EnsureTool(_ context.Context, name, _, pass string) error {
	f.tools = append(f.tools, name)
	if f.pass == nil {
		f.pass = map[string]string{}
	}
	f.pass[name] = pass
	return nil
}
func (f *fakeToolDB) DropTool(_ context.Context, name string) error {
	f.toolDrops = append(f.toolDrops, name)
	return nil
}

func TestDBAdmin(t *testing.T) {
	e := newEnv(t)
	my, pg := &fakeToolDB{}, &fakeToolDB{}
	e.srv.Sites.DB, e.srv.Sites.PG = my, pg
	var got *http.Request
	var body string
	tool := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
		w.Header().Set("Content-Security-Policy", "default-src *")
		http.SetCookie(w, &http.Cookie{Name: "tool", Value: "1", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "hpanel_session", Value: "fixed", Path: "/"})
		io.WriteString(w, "tool page")
	})
	pma := httptest.NewServer(tool)
	defer pma.Close()
	sock := filepath.Join(t.TempDir(), "pg.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	pgs := &http.Server{Handler: tool}
	go pgs.Serve(ln)
	defer pgs.Close()

	e.login()
	e.post("/sites", url.Values{"domain": {"a.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"b.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"wp"}})
	e.post("/sites/1/db", url.Values{"name": {"pg"}, "engine": {"postgres"}})
	e.post("/sites/2/db", url.Values{"name": {"wp"}})
	if _, page := e.get("/sites/1"); strings.Contains(page, "/dbadmin/") {
		t.Fatal("button shown without the tools")
	}
	if c, _ := e.get("/dbadmin/1/"); c != 404 {
		t.Fatalf("not installed: %d", c)
	}
	e.srv.DBAdmin = &DBAdmin{PMAAddr: strings.TrimPrefix(pma.URL, "http://"), PMASecret: "s3cret", PGSocket: sock}
	if _, page := e.get("/sites/1"); !strings.Contains(page, `href="/dbadmin/1/"`) || !strings.Contains(page, "phpMyAdmin</a>") || !strings.Contains(page, "pgAdmin</a>") {
		t.Fatal("buttons missing")
	}

	// A forged header never reaches the tool, nor does the panel's session.
	req, _ := http.NewRequest("POST", e.url+"/dbadmin/1/index.php?route=/sql&q=a%2Fb", strings.NewReader("sql=select+1"))
	req.Header.Set("X-HPanel-DB", "b_ro_wp")
	req.Header.Set("X_HPanel_DB", "b_ro_wp")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h := got.Header
	if resp.StatusCode != 200 || body != "sql=select+1" || got.URL.RequestURI() != "/index.php?route=/sql&q=a%2Fb" {
		t.Fatalf("%d %q %s", resp.StatusCode, body, got.URL)
	}
	if h.Get("X-HPanel-DB") != "a_ro_wp" || len(h.Values("X-HPanel-DB")) != 1 || h.Get("X_HPanel_DB") != "" || h.Get("X-HPanel-User") != "a_ro_wp-panel" ||
		h.Get("X-HPanel-Pass") != my.pass["a_ro_wp"] || h.Get("X-HPanel-Secret") != "s3cret" || h.Get("X-HPanel-Base") != e.url+"/dbadmin/1/" {
		t.Fatalf("headers %v", h)
	}
	if strings.Contains(h.Get("Cookie"), "hpanel_") {
		t.Fatalf("panel session sent to the tool: %s", h.Get("Cookie"))
	}
	ck := resp.Header.Values("Set-Cookie")
	if len(ck) != 1 || !strings.HasPrefix(ck[0], "tool=1; Path=/dbadmin/1/") {
		t.Fatalf("cookies %q", ck)
	}
	if csp := resp.Header.Values("Content-Security-Policy"); len(csp) != 1 || !strings.Contains(csp[0], "connect-src "+e.url+"/dbadmin/1/ ") {
		t.Fatalf("csp %q", csp)
	}
	e.get("/dbadmin/1/themes/x.css")
	if len(my.tools) != 1 {
		t.Fatalf("account prepared %d times", len(my.tools))
	}
	if my.pass["a_ro_wp"] == "" {
		t.Fatal("no password")
	}

	// pgAdmin: polling of a forgotten tab does not keep it running.
	defer func() { timeNow = time.Now }()
	if c, _ := e.get("/dbadmin/2/misc/ping"); c != 503 {
		t.Fatalf("poll with pgAdmin idle: %d", c)
	}
	if c, _ := e.get("/dbadmin/2/browser/"); c != 200 || got.Header.Get("X-Script-Name") != "/dbadmin/2" || got.Header.Get("X-HPanel-Idle") != "" ||
		got.Header.Get("X-HPanel-User") != "a_ro_pg-panel" || got.Header.Get("X-HPanel-Secret") != "" {
		t.Fatalf("pgadmin %d %v", c, got.Header)
	}
	if c, _ := e.get("/dbadmin/2/socket.io/?x=1"); c != 200 || got.Header.Get("X-HPanel-Idle") != "1" {
		t.Fatalf("poll while in use: %d", c)
	}
	timeNow = func() time.Time { return time.Now().Add(16 * time.Minute) }
	if c, _ := e.get("/dbadmin/2/socket.io/?x=1"); c != 503 {
		t.Fatalf("forgotten tab: %d", c)
	}
	if c, _ := e.get("/dbadmin/2/dashboard/dashboard_stats/1"); c != 503 {
		t.Fatalf("charts of a forgotten tab: %d", c)
	}
	timeNow = time.Now

	// A client reaches the databases of its own sites only, and loses them
	// with the site.
	e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}, "role": {"client"}, "sites": {"1"}})
	jar, _ := cookiejar.New(nil)
	admin := e.c
	e.c = &http.Client{Jar: jar}
	if c, page := e.get("/dbadmin/1/"); c != 401 && !strings.Contains(page, "password") {
		t.Fatalf("no session: %d", c)
	}
	e.get("/login")
	e.post("/login", url.Values{"username": {"ion"}, "password": {"parola-ion-123"}})
	if c, _ := e.get("/dbadmin/1/"); c != 200 {
		t.Fatalf("own database: %d", c)
	}
	got = nil
	if c, _ := e.get("/dbadmin/3/"); c != 404 || got != nil {
		t.Fatalf("other client's database: %d", c)
	}
	client := e.c
	e.c = admin
	e.get("/sites/1")
	e.post("/sites/1/db/1/delete", url.Values{})
	if len(my.toolDrops) != 1 || my.toolDrops[0] != "a_ro_wp" {
		t.Fatalf("tool account left behind: %v", my.toolDrops)
	}
	e.c = client
	if c, _ := e.get("/dbadmin/1/"); c != 404 {
		t.Fatalf("deleted database: %d", c)
	}
}
