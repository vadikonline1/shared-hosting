package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/firewall"
	"github.com/vadikonline1/shared-hosting/internal/notify"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

const (
	homeIP = "198.51.100.20"
	cafeIP = "203.0.113.50"
)

// ipEnv: an admin logged in at home, with the confirmation turned on.
func ipEnv(t *testing.T) (*env, chan string) {
	e := newEnv(t)
	d := t.TempDir()
	e.srv.FirewallBase, e.srv.FirewallRules, e.srv.FirewallTrigger = filepath.Join(d, "firewall.json"), filepath.Join(d, "rules.json"), filepath.Join(d, "apply")
	os.WriteFile(e.srv.FirewallBase, []byte(`{"backend":"nftables","public_tcp":[80,443],"ssh_port":22,"sftp_port":2222}`), 0o644)
	addr, mails := fakeSMTP(t)
	e.srv.Mailer = &notify.Mailer{Addr: addr, From: "hpanel@panel.host.ro"}
	e.c.Transport = browser(homeIP)
	e.login()
	return e, mails
}

// browser sends what a browser sends, from one address.
type browser string

func (b browser) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Accept", "text/html")
	return fromIP(b).RoundTrip(r)
}

// at opens a fresh browser at an address.
func (e *env) at(ip string) *env {
	c := *e
	jar, _ := cookiejar.New(nil)
	c.c = &http.Client{Jar: jar, Transport: browser(ip)}
	c.csrf = ""
	return &c
}

func (e *env) password() string {
	_, body := e.post("/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	return body
}

var (
	mailCodeRe = regexp.MustCompile(`(?m)^(\d{8})\r?$`)
	mailLinkRe = regexp.MustCompile(`https://panel\.host\.ro/access/link\?t=(\S+)`)
)

func readMail(t *testing.T, mails chan string) string {
	t.Helper()
	select {
	case m := <-mails:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("no mail")
	}
	return ""
}

func (e *env) enable(mails chan string) {
	e.t.Helper()
	if _, b := e.post("/access/enable", url.Values{"email": {"admin@exemplu.ro"}, "password": {"correct horse battery"}}); !strings.Contains(b, "Codul primit pe a•••@e•••.ro") {
		e.t.Fatalf("enable: %s", b)
	}
	code := mailCodeRe.FindStringSubmatch(readMail(e.t, mails))[1]
	if _, b := e.post("/access/confirm", url.Values{"code": {code}}); !strings.Contains(b, "confirmare pornită") {
		e.t.Fatalf("confirm: %s", b)
	}
}

func (e *env) sources() map[string]bool {
	rules, err := firewall.LoadRules(e.srv.FirewallRules)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]bool{}
	for _, r := range rules {
		out[r.Source+":"+itoa(int64(r.Port))] = true
	}
	return out
}

func TestIPNotAskedWithoutAWayToConfirm(t *testing.T) {
	e, mails := ipEnv(t)
	if s := e.sources(); !s[homeIP+"/32:22"] || !s[homeIP+"/32:2222"] {
		t.Fatalf("first address not opened: %v", s)
	}
	cafe := e.at(cafeIP)
	if b := cafe.password(); !strings.Contains(b, "Site nou") || !strings.Contains(b, "Pornește confirmarea") {
		t.Fatal("an admin with no way to confirm was locked out")
	}
	if s := e.sources(); s[cafeIP+"/32:22"] {
		t.Fatal("second address opened by itself")
	}
	// Someone with only the session can't point the account at their mailbox.
	if _, b := cafe.post("/access/enable", url.Values{"email": {"hot@exemplu.ro"}, "password": {"ghicit ghicit"}}); strings.Contains(b, "Codul primit") {
		t.Fatal("e-mail set without the password")
	}
	select {
	case m := <-mails:
		t.Fatalf("mail sent: %s", m)
	default:
	}
}

func TestIPConfirmByCode(t *testing.T) {
	e, mails := ipEnv(t)
	e.enable(mails)
	cafe := e.at(cafeIP)
	b := cafe.password()
	if !strings.Contains(b, "Adresa IP nu e confirmată") || strings.Contains(b, "admin@exemplu.ro") || !strings.Contains(b, "a•••@e•••.ro") {
		t.Fatalf("gate: %s", b)
	}
	if _, b := e.get("/users"); !strings.Contains(b, "autentificare de pe un IP neconfirmat") {
		t.Fatal("login not in the audit")
	}
	cafe.post("/access/code", url.Values{})
	m := readMail(t, mails)
	if strings.Contains(m, cafeIP) || !strings.Contains(m, "203.0.•••.•••") {
		t.Fatalf("address not masked: %s", m)
	}
	code := mailCodeRe.FindStringSubmatch(m)[1]
	// The code is of the session that asked: another one, at the same
	// address and with the same password, can't use it.
	other := e.at(cafeIP)
	other.password()
	if _, b := other.post("/access/confirm", url.Values{"code": {code}}); !strings.Contains(b, "Adresa IP nu e confirmată") {
		t.Fatal("code used by another session")
	}
	if _, b := cafe.post("/access/confirm", url.Values{"code": {code}}); !strings.Contains(b, "Adresa IP a fost confirmată") {
		t.Fatalf("confirm: %s", b)
	}
	if code, b := cafe.get("/"); code != 200 || !strings.Contains(b, "Site nou") {
		t.Fatal("still closed")
	}
	if s := e.sources(); !s[cafeIP+"/32:22"] || !s[cafeIP+"/32:2222"] {
		t.Fatalf("SSH and SFTP not opened: %v", s)
	}
	// Removed from home: closed again, for the open session too.
	list, _ := e.srv.Store.TrustedIPs(1)
	for _, x := range list {
		e.post("/access/delete", url.Values{"id": {itoa(x.ID)}}) // home itself is refused
	}
	if s := e.sources(); len(s) != 2 || !s[homeIP+"/32:22"] {
		t.Fatalf("after delete: %v", s)
	}
	if _, b := cafe.get("/users"); !strings.Contains(b, "Adresa IP nu e confirmată") {
		t.Fatal("deleted address still works")
	}
}

func TestIPCodeGuessing(t *testing.T) {
	e, mails := ipEnv(t)
	e.enable(mails)
	cafe := e.at(cafeIP)
	cafe.password()
	cafe.post("/access/code", url.Values{})
	code := mailCodeRe.FindStringSubmatch(readMail(t, mails))[1]
	for i := 0; i < codeTries; i++ {
		cafe.post("/access/confirm", url.Values{"code": {"0"}})
	}
	if _, b := cafe.post("/access/confirm", url.Values{"code": {code}}); strings.Contains(b, "a fost confirmată") {
		t.Fatal("right code accepted after too many wrong ones")
	}
	if s := e.sources(); s[cafeIP+"/32:22"] {
		t.Fatal("opened")
	}
	// The mailbox can't be flooded.
	for i := 0; i < 5; i++ {
		cafe.post("/access/code", url.Values{})
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(mails); n > 2 {
		t.Fatalf("%d more mails", n)
	}
}

func TestIPConfirmByLink(t *testing.T) {
	e, mails := ipEnv(t)
	e.enable(mails)
	cafe := e.at(cafeIP)
	cafe.password()
	cafe.post("/access/code", url.Values{})
	tok, _ := url.QueryUnescape(mailLinkRe.FindStringSubmatch(readMail(t, mails))[1])
	// Opening it (a mail scanner) does nothing.
	cafe.get("/access/link?t=" + url.QueryEscape(tok))
	// The owner clicks a link they didn't ask for, at home or on a phone:
	// the stranger's address stays closed.
	for _, b := range []*env{e, e.at("192.0.2.4")} {
		if _, body := b.post("/access/link", url.Values{"t": {tok}}); !strings.Contains(body, "Nu s-a confirmat nimic") {
			t.Fatalf("link used elsewhere: %s", body)
		}
	}
	if s := e.sources(); s[cafeIP+"/32:22"] {
		t.Fatal("opened by someone else's click")
	}
	// The same browser, but at another address by now.
	cafe.c.Transport = browser("192.0.2.5")
	cafe.post("/access/link", url.Values{"t": {tok}})
	if s := e.sources(); len(s) != 2 {
		t.Fatalf("opened for a changed address: %v", s)
	}
	cafe.c.Transport = browser(cafeIP)
	if _, b := cafe.post("/access/link", url.Values{"t": {tok}}); !strings.Contains(b, "Adresa IP a fost confirmată") {
		t.Fatalf("link: %s", b)
	}
	if _, b := cafe.post("/access/link", url.Values{"t": {tok}}); !strings.Contains(b, "deja folosit") {
		t.Fatal("link used twice")
	}
}

// TestIPGateMatrix calls every panel route from an address that isn't
// confirmed, before and during the view-only access. A route added later is
// covered as soon as it is in server.go.
func TestIPGateMatrix(t *testing.T) {
	e, mails := ipEnv(t)
	e.post("/sites", url.Values{"domain": {"blog.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"wp"}})
	e.enable(mails)
	e.srv.DBAdmin = &DBAdmin{PMAAddr: "127.0.0.1:1"}
	src, _ := os.ReadFile("server.go")
	routes := regexp.MustCompile(`authed\.HandleFunc\("(GET|POST) ([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	routes = append(routes, []string{"", "GET", "/dbadmin/1/index.php"}, []string{"", "POST", "/dbadmin/1/index.php"}, []string{"", "GET", "/dbadmin/1-full/"})
	if len(routes) < 100 {
		t.Fatalf("%d routes", len(routes))
	}
	cafe := e.at(cafeIP)
	cafe.password()
	stay := &http.Client{Jar: cafe.c.Jar, Transport: fromIP(cafeIP), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	try := func(state string, open map[string]bool) {
		for _, m := range routes {
			path := strings.ReplaceAll(strings.ReplaceAll(m[2], "{$}", ""), "{id}", "1")
			path = regexp.MustCompile(`\{\w+\}`).ReplaceAllString(path, "1")
			if path == "/logout" || open[path] {
				continue
			}
			var body io.Reader
			if m[1] == "POST" {
				body = strings.NewReader(url.Values{"csrf": {cafe.csrf}}.Encode())
			}
			req, _ := http.NewRequest(m[1], e.url+path, body)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res, err := stay.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("%s: %s %s: %d", state, m[1], path, res.StatusCode)
			}
		}
	}
	try("not confirmed", map[string]bool{"/access": true})
	if _, b := cafe.post("/access/view", url.Values{}); !strings.Contains(b, "Starea site-urilor") || !strings.Contains(b, "blog.ro") {
		t.Fatalf("view: %s", b)
	}
	readMail(t, mails)
	try("view only", map[string]bool{"/access": true, "/view": true})
	for op, v := range map[string]url.Values{
		"add": {"ip": {cafeIP}}, "mode": {}, "delete": {"id": {"1"}}, "enable": {"email": {"x@y.ro"}, "password": {"correct horse battery"}},
	} {
		cafe.post("/access/"+op, v)
	}
	if list, _ := e.srv.Store.TrustedIPs(0); len(list) != 1 || !e.srv.ipConfirmOn() {
		t.Fatalf("changed from view-only access: %+v", list)
	}
	if s := e.sources(); len(s) != 2 {
		t.Fatalf("firewall: %v", s)
	}
	select {
	case m := <-mails:
		t.Fatalf("mail to another address: %s", m)
	default:
	}
}

func TestViewAccessExpires(t *testing.T) {
	e, mails := ipEnv(t)
	e.enable(mails)
	defer func() { timeNow = time.Now }()
	start := time.Now()
	cafe := e.at(cafeIP)
	cafe.password()
	open := func() bool {
		_, b := cafe.post("/access/view", url.Values{})
		return strings.Contains(b, "Starea site-urilor")
	}
	if !open() {
		t.Fatal("view not opened")
	}
	timeNow = func() time.Time { return start.Add(29 * time.Minute) }
	if _, b := cafe.get("/view"); !strings.Contains(b, "Starea site-urilor") {
		t.Fatal("closed early")
	}
	// Another address or browser doesn't share it.
	cafe.c.Transport = browser("192.0.2.5")
	if _, b := cafe.get("/view"); strings.Contains(b, "Starea site-urilor") {
		t.Fatal("works from another address")
	}
	cafe.c.Transport = browser(cafeIP)
	timeNow = func() time.Time { return start.Add(31 * time.Minute) }
	if _, b := cafe.get("/view"); strings.Contains(b, "Starea site-urilor") {
		t.Fatal("still open after 30 minutes")
	}
	open()
	timeNow = func() time.Time { return start.Add(65 * time.Minute) }
	if !open() {
		t.Fatal("third time refused")
	}
	timeNow = func() time.Time { return start.Add(100 * time.Minute) }
	if open() {
		t.Fatal("fourth time in a day")
	}
}

func TestIPConfirmByTOTP(t *testing.T) {
	e, _ := ipEnv(t)
	secret := auth.NewTOTPSecret()
	e.srv.Store.SetTOTPPending(1, secret)
	codes, stored := auth.NewRecoveryCodes()
	if err := e.srv.Store.EnableTOTP(1, 0, stored); err != nil {
		t.Fatal(err)
	}
	cafe := e.at(cafeIP)
	cafe.password()
	_, b := cafe.post("/login/2fa", url.Values{"code": {codes[0]}})
	if !strings.Contains(b, "Adresa IP nu e confirmată") {
		t.Fatalf("gate: %s", b)
	}
	if _, b := cafe.post("/access/totp", url.Values{"code": {codes[0]}}); strings.Contains(b, "a fost confirmată") {
		t.Fatal("code used twice")
	}
	if _, b := cafe.post("/access/totp", url.Values{"code": {codes[1]}}); !strings.Contains(b, "a fost confirmată") {
		t.Fatalf("totp: %s", b)
	}
}

func TestOpeningAccessToOthersAsksAgain(t *testing.T) {
	e, mails := ipEnv(t)
	e.post("/sites", url.Values{"domain": {"blog.ro"}, "kind": {"php"}})
	e.enable(mails)
	e.srv.Store.Elevate(sessOf(e), time.Now().Add(-time.Minute))
	other := "192.0.2.77"
	tries := func() {
		e.post("/access/add", url.Values{"ip": {other}, "note": {"birou"}})
		e.post("/firewall", url.Values{"service": {"ssh"}, "source": {"192.0.2.78"}})
		e.post("/sites/1/sftp-temp", url.Values{"ttl": {"1h"}, "ip": {"192.0.2.79"}})
	}
	tries()
	if s := e.sources(); len(s) != 2 {
		t.Fatalf("opened without a code: %v", s)
	}
	// Their own address needs none.
	if _, b := e.post("/sites/1/sftp-temp", url.Values{"ttl": {"1h"}, "my_ip": {"1"}}); !strings.Contains(b, "Cont SFTP temporar creat") {
		t.Fatal("own address refused")
	}
	e.post("/access/code", url.Values{})
	e.post("/access/confirm", url.Values{"code": {mailCodeRe.FindStringSubmatch(readMail(t, mails))[1]}})
	tries()
	s := e.sources()
	for _, want := range []string{other + "/32:22", other + "/32:2222", "192.0.2.78/32:22", "192.0.2.79/32:2222"} {
		if !s[want] {
			t.Errorf("missing %s in %v", want, s)
		}
	}
	if _, b := e.post("/access/add", url.Values{"ip": {"10.0.0.0/8"}}); !strings.Contains(b, "prea mare") {
		t.Fatal("huge network accepted")
	}
	if _, b := e.get("/firewall"); !strings.Contains(b, "IP confirmat de admin") {
		t.Fatal("not shown in the firewall")
	}
}

func sessOf(e *env) string {
	u, _ := url.Parse(e.url)
	for _, c := range e.c.Jar.Cookies(u) {
		if c.Name == auth.CookieName {
			return auth.TokenHash(c.Value)
		}
	}
	return ""
}

func TestClientAddresses(t *testing.T) {
	e, mails := ipEnv(t)
	e.get("/users")
	e.post("/users", url.Values{"username": {"ion"}, "password": {"parola-lunga-123"}, "role": {"client"}, "email": {"ion@exemplu.ro"}})
	login := func(ip, remember string) (*env, string) {
		c := e.at(ip)
		c.post("/login/email", url.Values{"email": {"ion@exemplu.ro"}})
		tok, _ := url.QueryUnescape(linkRe.FindStringSubmatch(readMail(t, mails))[2])
		_, b := c.post("/login/link", url.Values{"t": {tok}, "remember": {remember}})
		return c, b
	}
	login("192.0.2.1", "")
	s := e.sources()
	if !s["192.0.2.1/32:2222"] || s["192.0.2.1/32:22"] {
		t.Fatalf("a client gets SFTP, never SSH: %v", s)
	}
	if _, b := login("192.0.2.2", "1"); !strings.Contains(b, "Panou de control") {
		t.Fatal("login link with the box ticked asked again")
	}
	c, b := login("192.0.2.3", "")
	if !strings.Contains(b, "Adresa IP nu e confirmată") || strings.Contains(b, "confirm-ip") {
		t.Fatal("unticked box still confirmed the address")
	}
	// Someone else's entries can't be deleted.
	for _, id := range []string{"1", "2"} {
		c.post("/access/delete", url.Values{"id": {id}})
	}
	if l, _ := e.srv.Store.TrustedIPs(0); len(l) != 3 {
		t.Fatalf("%+v", l)
	}
	uid, _ := e.srv.Store.UserByName("ion")
	e.post("/users/"+itoa(uid.ID)+"/delete", url.Values{})
	if s := e.sources(); len(s) != 2 {
		t.Fatalf("addresses of a deleted user: %v", s)
	}
}

func TestUnconfirmedAdminIsNotExemptFromBans(t *testing.T) {
	e, sh := shieldEnv(t)
	e.login()
	e.srv.Store.VerifyEmail(1, "admin@exemplu.ro")
	cafe := e.at(cafeIP)
	cafe.password()
	cafe.get("/")
	if sh.Allowed(netip.MustParseAddr(cafeIP)) {
		t.Fatal("a stolen password puts the address on the allow list")
	}
	if !sh.Allowed(netip.MustParseAddr(homeIP)) {
		t.Fatal("the confirmed one isn't on it")
	}
}

func TestTrustPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7/32", "::ffff:203.0.113.7": "203.0.113.7/32", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"10.130.70.0/24": "10.130.70.0/24", "10.0.0.0/8": "", "2001:db8::/32": "", "": "", "0.0.0.0": "", "0.0.0.0/0": "", "x": "",
	} {
		if got, err := TrustPrefix(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if maskEmail("ion@mail.exemplu.ro") != "i•••@m•••.ro" || maskEmail("") != "•••" || maskIP("2001:db8:1::1") != "2001:db8:•••" {
		t.Error("masks", maskEmail("ion@mail.exemplu.ro"), maskIP("2001:db8:1::1"))
	}
}

// Every rule must pass root's own check, or root refuses the whole file.
func TestFirewallFileStaysValid(t *testing.T) {
	e, _ := ipEnv(t)
	for i := 0; i < 60; i++ {
		id, err := e.srv.Store.CreateUser("u"+itoa(int64(i)), "x", store.RoleAdmin)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 25; j++ {
			err = e.srv.Store.AddTrustedIP(id, "10."+itoa(int64(i))+"."+itoa(int64(j))+".1/32", "", "manual")
		}
		if err == nil {
			t.Fatal("no limit per user")
		}
	}
	if err := e.srv.syncFirewall(); err != nil {
		t.Fatal(err)
	}
	var raw []json.RawMessage
	b, _ := os.ReadFile(e.srv.FirewallRules)
	json.Unmarshal(b, &raw)
	if _, err := firewall.LoadRules(e.srv.FirewallRules); err != nil || len(raw) != firewall.MaxRules {
		t.Fatalf("%d rules: %v", len(raw), err)
	}
}
