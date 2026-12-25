package web

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/notify"
)

func TestDBFull(t *testing.T) {
	defer func() { timeNow = time.Now }()
	e := newEnv(t)
	e.srv.Sites.DB, e.srv.Sites.PG = &fakeToolDB{}, &fakeToolDB{}
	// Each fake instance answers with its number and the database it was given.
	listen := func(name string) string {
		sock := filepath.Join(t.TempDir(), "s.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s:%s:%s", name, r.Header.Get("X-HPanel-DB"), r.Header.Get("X-Script-Name"))
		})}
		go srv.Serve(ln)
		t.Cleanup(func() { srv.Close() })
		return sock
	}
	e.login()
	e.post("/sites", url.Values{"domain": {"a.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"b.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"pg"}, "engine": {"postgres"}}) // 1
	e.post("/sites/2/db", url.Values{"name": {"pg"}, "engine": {"postgres"}}) // 2
	e.post("/sites/1/db", url.Values{"name": {"wp"}})                         // 3
	e.srv.DBAdmin = &DBAdmin{PGSocket: listen("shared")}
	if c, _ := e.get("/sites/1/db/1/full"); c != 404 {
		t.Fatalf("not installed: %d", c)
	}
	e.srv.DBAdmin.FullSockets = []string{listen("one"), listen("two")}
	if _, p := e.get("/sites/1"); strings.Count(p, "/full\"") != 1 {
		t.Fatal("one button expected, for the PostgreSQL database")
	}
	for _, p := range []string{"/sites/1/db/3/full", "/sites/2/db/1/full", "/dbadmin/3-full/", "/dbadmin/01-full/"} {
		if c, _ := e.get(p); c != 404 {
			t.Fatalf("%s: %d", p, c)
		}
	}
	if c, b := e.get("/dbadmin/1-full/"); c != 403 {
		t.Fatalf("without unlocking: %d %s", c, b)
	}
	if _, b := e.post("/sites/1/db/1/full", url.Values{"password": {"gresita-123"}}); !strings.Contains(b, "confirmarea nu e corectă") {
		t.Fatal("wrong password accepted")
	}
	if c, _ := e.get("/dbadmin/1-full/"); c != 403 {
		t.Fatal("opened by a wrong password")
	}
	pass := "parola-client-1"
	mk := func(name, email, site string) *http.Client {
		old := e.c
		e.get("/users")
		e.post("/users", url.Values{"username": {name}, "password": {pass}, "role": {"client"}, "email": {email}, "sites": {site}})
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		e.c = c
		e.get("/login")
		if email == "" {
			e.post("/login", url.Values{"username": {name}, "password": {pass}})
		} else {
			_, tok, _ := e.srv.Auth.RequestLink("127.0.0.1", email)
			e.post("/login/link", url.Values{"t": {tok}})
		}
		e.c = old
		return c
	}
	adm, ion, ana := e.c, mk("ion", "", "1"), mk("ana", "ana@x.ro", "2")

	// ion, by password, on database 1.
	e.c = ion
	e.get("/sites/1")
	if c, _ := e.get("/sites/2/db/2/full"); c != 404 {
		t.Fatal("other client's database offered")
	}
	if _, b := e.post("/sites/1/db/1/full", url.Values{"password": {pass}}); !strings.Contains(b, `href="/dbadmin/1-full/"`) {
		t.Fatal("not opened")
	}
	if c, b := e.get("/dbadmin/1-full/browser/"); c != 200 || b != "one:a_ro_pg:/dbadmin/1-full" {
		t.Fatalf("%d %s", c, b)
	}
	if _, b := e.get("/dbadmin/1/browser/"); b != "shared:a_ro_pg:/dbadmin/1" {
		t.Fatalf("normal address: %s", b)
	}
	// Not for others, even with access to the site.
	e.c = adm
	if c, _ := e.get("/dbadmin/1-full/browser/"); c != 403 {
		t.Fatalf("another user's lease: %d", c)
	}

	// ana, by e-mail code.
	addr, mails := fakeSMTP(t)
	e.srv.Mailer = &notify.Mailer{Addr: addr, From: "hpanel@panel.host.ro"}
	e.c = ana
	e.get("/sites/2")
	e.post("/sites/2/db/2/full", url.Values{"op": {"code"}})
	code := regexp.MustCompile(`(?m)^([0-9]{8})\r?$`).FindStringSubmatch(<-mails)
	if code == nil {
		t.Fatal("no code in the mail")
	}
	if _, b := e.post("/sites/2/db/2/full", url.Values{"password": {pass}}); strings.Contains(b, "/dbadmin/2-full/") {
		t.Fatal("password accepted from an e-mail user")
	}
	if _, b := e.post("/sites/2/db/2/full", url.Values{"code": {code[1]}}); !strings.Contains(b, "/dbadmin/2-full/") {
		t.Fatal("code refused")
	}
	if _, b := e.get("/dbadmin/2-full/"); b != "two:b_ro_pg:/dbadmin/2-full" {
		t.Fatalf("got %s", b)
	}
	d2, _ := e.srv.Store.Database(2)
	uAna, _ := e.srv.Store.UserByName("ana")
	if e.srv.fullCheckCode(uAna, d2, code[1]) {
		t.Fatal("code used twice")
	}

	// Time is up; a panel restart does not forget the leases.
	e.srv.DBAdmin.full = fullState{}
	if c, _ := e.get("/dbadmin/2-full/"); c != 200 {
		t.Fatal("lease lost by a restart")
	}
	at := func(d time.Duration) { now := time.Now().Add(d); timeNow = func() time.Time { return now } }
	at(fullTTL + time.Second)
	if c, _ := e.get("/dbadmin/2-full/"); c != 403 {
		t.Fatal("still open after 10 minutes")
	}
	// The places cool down: only the same database may use its own again.
	d1, _ := e.srv.Store.Database(1)
	d2.ID, d2.Name = 99, "alta"
	if _, err := e.srv.fullOpen(d2, 50, "x"); err != errFullBusy {
		t.Fatalf("place given to another database: %v", err)
	}
	if l, err := e.srv.fullOpen(d1, 50, "x"); err != nil || l.Slot != 0 {
		t.Fatalf("same database: %+v %v", l, err)
	}
	at(fullTTL + fullCooldown + time.Minute)
	if l, err := e.srv.fullOpen(d2, 51, "x"); err != nil || l.Slot != 1 {
		t.Fatalf("after cooling down: %+v %v", l, err)
	}
}

// A terminal's connection does not outlive the ten minutes.
func TestDBFullCutsOpenConnections(t *testing.T) {
	defer func() { timeNow = time.Now }()
	e := newEnv(t)
	e.srv.Sites.PG = &fakeToolDB{}
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, _ := net.Listen("unix", sock)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "x")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})}
	go srv.Serve(ln)
	defer srv.Close()
	e.login()
	e.post("/sites", url.Values{"domain": {"a.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"pg"}, "engine": {"postgres"}})
	e.srv.DBAdmin = &DBAdmin{PGSocket: sock, FullSockets: []string{sock}}
	u, _ := e.srv.Store.User(1)
	d, _ := e.srv.Store.Database(1)
	timeNow = func() time.Time { return time.Now().Add(-fullTTL + time.Second) }
	base, _ := url.Parse(e.url)
	sess := ""
	for _, c := range e.c.Jar.Cookies(base) {
		if c.Name == auth.CookieName {
			sess = c.Value
		}
	}
	if _, err := e.srv.fullOpen(d, u.ID, auth.TokenHash(sess)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { e.get("/dbadmin/1-full/x"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still open")
	}
}
