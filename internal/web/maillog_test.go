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
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestMailLog(t *testing.T) {
	e := newEnv(t)
	e.login()
	m := e.srv.Sites
	logPath := filepath.Join(t.TempDir(), "mainlog")
	m.EximLog = logPath
	notes := make(chan string, 10)
	m.Notify = func(subj, body string) { notes <- subj + "\n" + body }
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"alt.ro"}, "kind": {"php"}})
	site, err := e.srv.Store.Site(1)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r := &outmail.LogReader{Path: logPath}
	defer r.Close()
	n := 0
	logf := func(format string, a ...any) {
		t.Helper()
		f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		fmt.Fprintf(f, time.Now().Add(-time.Second).Format("2006-01-02 15:04:05 ")+format+"\n", a...)
		f.Close()
	}
	id := func() string { n++; return fmt.Sprintf("1xdoOx-%011d-1Ltt", n) }
	send := func(slug, from, subject, to, extra string) string {
		x := id()
		logf("%s hpanel-out site=%s n=1 score=6.6 action=add_header class= hold= hfrom=%s script=0:form.php cwd=/home/x%s", x, slug, from, extra)
		logf(`%s <= %s U=hp_x P=local S=400 T="%s" for %s`, x, from, subject, to)
		return x
	}
	read := func() {
		t.Helper()
		if err := m.ReadMailLog(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	x := send(site.Slug, "contact@shop.ro", `Comand\304\203 <b>nou\304\203</b>`, "client@ex.com", "")
	logf(`%s => client@ex.com F=<contact@shop.ro> R=dnslookup T=remote_smtp H=mx [192.0.2.1] C="250 queued"`, x)
	logf("%s Completed", x)
	// A mailbox, the panel itself, a bounce and an incoming message.
	x = id()
	logf("%s hpanel-out site= n=1 score=1 action= class= hold= hfrom=ana@shop.ro script= cwd=", x)
	logf(`%s <= ana@shop.ro H=(pc) [198.51.100.7]:4 P=esmtpsa A=dovecot_plain:ana@shop.ro S=9 T="Salut" for b@ex.com`, x)
	logf("%s ** b@ex.com F=<ana@shop.ro> R=dnslookup T=remote_smtp H=mx [192.0.2.1]: SMTP error from remote mail server after RCPT TO:<b@ex.com>: 550 5.1.1 User unknown", x)
	logf("%s Completed", x)
	send("", "hpanel@panel.host.ro", "Notificare", "admin@ex.com", "")
	x = id()
	logf("%s hpanel-out site= n=1 score= action= class= hold= hfrom=mailer-daemon@panel.host.ro script= cwd=", x)
	logf(`%s <= <> R=y U=Debian-exim P=local S=9 T="Mail delivery failed" for hp@panel.host.ro`, x)
	x = id()
	logf(`%s <= far@far.example H=mx [203.0.113.9]:4 P=esmtp S=9 T="Incoming" for ana@shop.ro`, x)
	logf(`%s => ana <ana@shop.ro> F=<far@far.example> R=hp_mailboxes T=dovecot_lmtp C="250 Saved"`, x)
	read()

	_, body := e.get("/maillog")
	for _, want := range []string{"Comandă &lt;b&gt;nouă&lt;/b&gt;", "form.php", "client@ex.com", "Salut", "Notificare", "site shop.ro", "/maillog/1\""} {
		if !strings.Contains(body, want) {
			t.Fatalf("journal: missing %q", want)
		}
	}
	for _, no := range []string{"Mail delivery failed", "Incoming", "<b>nouă"} {
		if strings.Contains(body, no) {
			t.Fatalf("journal: %q must not be there", no)
		}
	}
	if _, body := e.get("/maillog?status=failed"); !strings.Contains(body, "Salut") || strings.Contains(body, "Comandă") {
		t.Fatal("status filter")
	}
	if _, body := e.get("/maillog?q=client%40"); !strings.Contains(body, "Comandă") || strings.Contains(body, "Salut") {
		t.Fatal("search")
	}
	if _, body := e.get("/maillog?q=%25"); strings.Contains(body, "Comandă") {
		t.Fatal("% is not a wildcard")
	}
	if _, body := e.get("/maillog?key=box:ana%40shop.ro"); !strings.Contains(body, "Salut") || strings.Contains(body, "Comandă") {
		t.Fatal("sender filter")
	}
	if _, body := e.get("/maillog/2"); !strings.Contains(body, "550 5.1.1 User unknown") || !strings.Contains(body, "nelivrat") {
		t.Fatal("message page")
	}
	// A site's journal has only its own mail.
	if _, body := e.get("/sites/1/maillog"); !strings.Contains(body, "Comandă") || !strings.Contains(body, "Salut") || strings.Contains(body, "Notificare") || strings.Contains(body, "/maillog/settings") {
		t.Fatal("site journal")
	}
	if code, _ := e.get("/sites/2/maillog/1"); code != 404 {
		t.Fatalf("another site's message: %d", code)
	}
	if _, body := e.get("/sites/2/maillog?key=site:1"); strings.Contains(body, "Comandă") {
		t.Fatal("another site's journal")
	}
	send(site.Slug, "contact@shop.ro", "=1+1", "x@ex.com", "")
	read()
	if _, body := e.get("/maillog?format=csv"); !strings.Contains(body, "'=1+1") || !strings.Contains(body, "client@ex.com") {
		t.Fatalf("csv: %s", body)
	}

	// Nothing unusual so far.
	m.CheckMailSenders(ctx, time.Time{})
	if e.srv.Store.OpenMailAlerts() != 0 {
		t.Fatal("alert for normal mail")
	}

	// A mailbox over its limit: alert once, no quarantine.
	for range 3 {
		logf("H=(pc) [198.51.100.7]:4 A=dovecot_plain:ana@shop.ro F=<ana@shop.ro> rejected RCPT <z@ex.com>: hpanel-limit")
	}
	read()
	m.CheckMailSenders(ctx, time.Time{})
	m.CheckMailSenders(ctx, time.Time{})
	if s := <-notes; !strings.Contains(s, "ana@shop.ro") || !strings.Contains(s, "3 destinatari refuzați") || !strings.Contains(s, "parola căsuței") {
		t.Fatal(s)
	}
	if len(notes) != 0 {
		t.Fatal("notified twice")
	}
	_, body = e.get("/maillog")
	if !strings.Contains(body, "limita pe oră a căsuței depășită") || !strings.Contains(body, `<span class="nav-count">1</span>`) {
		t.Fatal("alert not shown")
	}
	if _, body := e.post("/maillog/alerts/1/close", url.Values{}); !strings.Contains(body, "Alerta a fost închisă") {
		t.Fatal(body)
	}
	m.CheckMailSenders(ctx, time.Time{})
	if e.srv.Store.OpenMailAlerts() != 0 {
		t.Fatal("checked mail judged again")
	}

	// With automatic quarantine off, a spam run only alerts.
	spamRun := func(slug, from string) {
		for i := range 40 {
			to := fmt.Sprintf("v%d@ex.com", i)
			x := send(slug, from, "Ai castigat", to, "")
			if i%2 == 0 {
				logf("%s ** %s F=<%s> R=dnslookup T=remote_smtp H=mx [192.0.2.1]: SMTP error from remote mail server after end of data: 550 5.7.1 Rejected as spam", x, to, from)
			}
		}
		read()
	}
	if _, body := e.post("/maillog/settings", url.Values{"days": {"14"}}); !strings.Contains(body, "Setările jurnalului au fost salvate") || m.MailLogAuto() || m.MailLogKeep() != 14 {
		t.Fatal(body)
	}
	alt, _ := e.srv.Store.Site(2)
	spamRun(alt.Slug, "contact@alt.ro")
	m.CheckMailSenders(ctx, time.Time{})
	if s := <-notes; !strings.Contains(s, "Se trimite spam de la: alt.ro") || !strings.Contains(s, "nu a fost oprit") {
		t.Fatal(s)
	}
	if s, _ := e.srv.Store.Site(2); s.Suspended {
		t.Fatal("stopped although automatic quarantine is off")
	}

	// On (default): the site is stopped and its mail held.
	e.post("/maillog/settings", url.Values{"days": {"30"}, "auto": {"1"}})
	spamRun(site.Slug, "contact@shop.ro")
	m.CheckMailSenders(ctx, time.Time{})
	if s := <-notes; !strings.Contains(s, "Site în carantină: shop.ro") || !strings.Contains(s, "refuzați de serverele lor ca spam") || !strings.Contains(s, "Ai castigat") {
		t.Fatal(s)
	}
	q, err := e.srv.Store.ActiveQuarantine(1)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := e.srv.Store.Site(1); !s.Suspended {
		t.Fatal("site not stopped")
	}
	// Released: the old mail does not put it back.
	e.post(fmt.Sprintf("/quarantine/%d/release", q.ID), url.Values{"mail": {"delete"}})
	m.CheckMailSenders(ctx, time.Time{})
	if _, err := e.srv.Store.ActiveQuarantine(1); err != store.ErrNotFound {
		t.Fatal("back in quarantine for mail already checked")
	}

	// Pruned by age; a deleted site takes its journal with it.
	if err := e.srv.Store.PruneMailLog(time.Now().Add(-time.Hour), 1000); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.srv.Store.OutMessages(store.MailFilter{Limit: 1000, SiteID: 1}); len(l) == 0 {
		t.Fatal("recent mail pruned")
	}
	if err := e.srv.Store.DeleteSite(1); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.srv.Store.OutMessages(store.MailFilter{Limit: 1000, Key: "site:1"}); len(l) != 0 {
		t.Fatal("journal of a deleted site kept")
	}
	_ = e.srv.Store.PruneMailLog(time.Now().Add(time.Hour), 1000)
	if l, _ := e.srv.Store.OutMessages(store.MailFilter{Limit: 1000}); len(l) != 0 {
		t.Fatal("old mail kept")
	}
}
