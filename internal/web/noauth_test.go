package web

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/outmail"
)

// Without a login only the administrator gets mail; what is refused shows in
// the journal and is told once, and never stops the site.
func TestMailWithoutLogin(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.get("/sites")
	m := e.srv.Sites
	m.AdminMail = "Admin@ex.com"
	m.EximLog = filepath.Join(t.TempDir(), "mainlog")
	notes := make(chan string, 10)
	m.Notify = func(subj, body string) { notes <- subj + "\n" + body }
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(e.mailDir, n)); return string(b) }
	if err := m.WriteOutmail(); err != nil {
		t.Fatal(err)
	}
	if s := read("noauth_to"); !strings.Contains(s, "\nadmin@ex.com:\n") || strings.Contains(s, "all:") || len(read("panel_key")) != 64 {
		t.Fatalf("%q", s)
	}
	key := read("panel_key")
	e.post("/quarantine/noauth", url.Values{})
	if !strings.Contains(read("noauth_to"), "\nall:\n") {
		t.Fatal("switch off not written")
	}
	e.post("/quarantine/noauth", url.Values{"only": {"1"}})
	if strings.Contains(read("noauth_to"), "all:") || read("panel_key") != key {
		t.Fatal("switch on not written, or the key changed")
	}

	site, _ := e.srv.Store.Site(1)
	var b strings.Builder
	at := time.Now().Format("2006-01-02 15:04:05 ")
	for i := range 300 {
		fmt.Fprintf(&b, "%s1xdoOx-%011d-1Ltt hpanel-noauth site=%s user=hp_shop n=2\n", at, i, site.Slug)
	}
	fmt.Fprintf(&b, "%shpanel-noauth site= user= n=1\n", at)
	// The panel's own mail is the server's, not a mailbox's.
	fmt.Fprintf(&b, "%s1xdoOx-00000000999-1Ltt hpanel-out site= n=1 score= action= class= hold= hfrom=hpanel@panel.host.ro script= cwd=\n", at)
	fmt.Fprintf(&b, `%s1xdoOx-00000000999-1Ltt <= hpanel@panel.host.ro H=(h) [127.0.0.1]:9 P=esmtpa A=hp_panel:hpanel S=3 T="Cod" for c@ex.com`+"\n", at)
	if err := os.WriteFile(m.EximLog, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &outmail.LogReader{Path: m.EximLog}
	defer r.Close()
	if err := m.ReadMailLog(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	m.CheckMailSenders(context.Background(), time.Now().Add(-time.Hour))
	got := <-notes + <-notes
	if !strings.Contains(got, "shop.ro: e-mail refuzat") || !strings.Contains(got, "SMTP local") {
		t.Fatalf("%s", got)
	}
	select {
	case n := <-notes:
		t.Fatalf("one more: %s", n)
	case <-time.After(200 * time.Millisecond):
	}
	if q, _ := e.srv.Store.QuarantinedSites(); len(q) != 0 {
		t.Fatal("site stopped for refused mail")
	}
	_, body := e.get("/maillog?status=limit")
	if !strings.Contains(body, "600 destinatari refuzați") || !strings.Contains(body, "fără autentificare") {
		t.Fatal("not in the journal")
	}
	if _, body := e.get("/maillog?key=local:panel.host.ro"); !strings.Contains(body, "Cod") {
		t.Fatal("the panel's mail is not the server's")
	}
	if _, body := e.get("/quarantine"); !strings.Contains(body, `name="only" value="1" checked`) {
		t.Fatal("switch not shown")
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "trimite doar autentificat") {
		t.Fatal("site page does not say how to send")
	}
}
