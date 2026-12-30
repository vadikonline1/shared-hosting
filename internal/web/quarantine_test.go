package web

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/outmail"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// fakeQueue is an Exim queue: frozen messages by id, with their headers.
type fakeQueue struct {
	mu    sync.Mutex
	msgs  map[string]string // id -> X-HPanel-Site / Hold header lines
	calls []string

	broken bool
}

func (f *fakeQueue) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "-bp":
		var b strings.Builder
		for id := range f.msgs {
			b.WriteString(" 5m   1.2K " + id + " <hp_x@panel.host.ro> *** frozen ***\n          victim@example.com\n\n")
		}
		return []byte(b.String()), nil
	case "-Mvh":
		return []byte(args[1] + "-H\nhp_x 1 1\n<hp_x@panel.host.ro>\n-frozen 1\nXX\n1\nvictim@example.com\n\n" +
			"024F From: contact@shop.ro\n025T To: victim@example.com\n030  Subject: Câștigă un iPhone\n" + f.msgs[args[1]]), nil
	case "-Mvb":
		return []byte(args[1] + "-D\nClick aici: http://spam.example\n"), nil
	}
	return nil, nil
}

// ask is root's side.
func (f *fakeQueue) ask(action string, ids []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken {
		return errors.New("root nu răspunde")
	}
	for _, id := range ids {
		f.calls = append(f.calls, action+" "+id)
		delete(f.msgs, id)
	}
	return nil
}

func (f *fakeQueue) called(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestQuarantine(t *testing.T) {
	e := newEnv(t)
	e.login()
	fq := &fakeQueue{msgs: map[string]string{}}
	e.srv.Sites.OutQueue = &outmail.Queue{Run: fq.run, Ask: fq.ask}
	var notes []string
	var nmu sync.Mutex
	done := make(chan bool, 4)
	e.srv.Sites.Notify = func(subj, body string) {
		nmu.Lock()
		notes = append(notes, subj+"\n"+body)
		nmu.Unlock()
		done <- true
	}
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"php"}})
	site, err := e.srv.Store.Site(1)
	if err != nil {
		t.Fatal(err)
	}
	outsites := filepath.Join(e.mailDir, "outsites")
	read := func() string { b, _ := os.ReadFile(outsites); return string(b) }
	if !strings.Contains(read(), "shop.ro: site="+site.Slug+" gen=0 q=0 hour=200 day=1000 rcpt=50 tday=5000\n") {
		t.Fatalf("outsites: %q", read())
	}

	// Per-site limits and transactional senders.
	if _, body := e.post("/sites/1/outmail", url.Values{"hour": {"30"}, "day": {""}, "rcpt": {"0"}, "tday": {"800"}, "trans": {"Facturi@shop.ro, rezervari@shop.ro"}}); !strings.Contains(body, "Limitele de trimitere au fost salvate") {
		t.Fatal(body)
	}
	if !strings.Contains(read(), "hour=30 day=1000 rcpt=0 tday=800 trans=facturi@shop.ro,rezervari@shop.ro") {
		t.Fatalf("outsites: %q", read())
	}
	if _, body := e.post("/sites/1/outmail", url.Values{"trans": {"nu e adresa"}}); !strings.Contains(body, "adresă invalidă") {
		t.Fatal("bad sender accepted")
	}
	_, body := e.get("/sites/1")
	if !strings.Contains(body, "E-mailuri trimise de site") || !strings.Contains(body, "facturi@shop.ro, rezervari@shop.ro") {
		t.Fatal("site page: no outgoing mail card")
	}

	// Exim held mail over the hourly limit: the site goes into quarantine.
	fq.msgs["1xdoOx-000000001T5-1Ltt"] = "020  X-HPanel-Site: " + site.Slug + "\n029  X-HPanel-Hold: limita-ora 31.0 pe oră\n"
	fq.msgs["1xdoOx-000000001T9-1Qmx"] = "020  X-HPanel-Site: other\n025  X-HPanel-Hold: carantina\n"
	e.srv.Sites.CheckQuarantine(context.Background())
	<-done
	q, err := e.srv.Store.ActiveQuarantine(site.ID)
	if err != nil || !strings.Contains(q.Reason, "limita pe oră depășită") || !strings.Contains(q.Details, "Câștigă un iPhone") {
		t.Fatalf("%+v %v", q, err)
	}
	if s, _ := e.srv.Store.Site(site.ID); !s.Suspended {
		t.Fatal("site not stopped")
	}
	if !strings.Contains(read(), "q=1") {
		t.Fatal("outsites: site mail not held")
	}
	nmu.Lock()
	if len(notes) != 1 || !strings.Contains(notes[0], "Site în carantină: shop.ro") || !strings.Contains(notes[0], "Verificare fișiere") {
		t.Fatalf("notification: %q", notes)
	}
	nmu.Unlock()
	if q2, _ := e.srv.Store.Quarantine(q.ID); q2.Scan == "" {
		t.Fatal("no scan result")
	}
	// A second pass does not open another quarantine.
	e.srv.Sites.CheckQuarantine(context.Background())
	if all, _ := e.srv.Store.Quarantines(10); len(all) != 1 {
		t.Fatalf("%d quarantines", len(all))
	}

	// The site can't be started while in quarantine.
	if _, body := e.post("/sites/1/suspend", url.Values{"on": {"0"}}); !strings.Contains(body, "în carantină") {
		t.Fatal("started while quarantined")
	}
	_, body = e.get("/quarantine")
	for _, want := range []string{"shop.ro", "Câștigă un iPhone", "limita pe oră depășită", "/quarantine/msg/1xdoOx-000000001T5-1Ltt", `<span class="nav-count">1</span>`} {
		if !strings.Contains(body, want) {
			t.Fatalf("quarantine page: missing %q", want)
		}
	}
	_, body = e.get("/quarantine/msg/1xdoOx-000000001T5-1Ltt")
	if !strings.Contains(body, "Click aici: http://spam.example") || !strings.Contains(body, "Subject: Câștigă un iPhone") {
		t.Fatal("message view")
	}
	if code, _ := e.get("/quarantine/msg/x;rm"); code != 404 {
		t.Fatalf("bad id: %d", code)
	}

	// The mail cannot be changed: the site must stay in quarantine, or the
	// held mail would put it back a few seconds later.
	fq.broken = true
	if _, body = e.post("/quarantine/1/release", url.Values{"mail": {"delete"}}); !strings.Contains(body, "root nu răspunde") {
		t.Fatal(body)
	}
	if _, err := e.srv.Store.ActiveQuarantine(site.ID); err != nil {
		t.Fatal("released with its mail still held")
	}
	fq.broken = false

	// Release: held mail deleted, site started, counters start again.
	_, body = e.post("/quarantine/1/release", url.Values{"mail": {"delete"}, "note": {"formular reparat"}})
	if !strings.Contains(body, "Site-ul a fost eliberat: 1 e-mailuri reținute au fost șterse") {
		t.Fatal(body)
	}
	if !fq.called("remove 1xdoOx-000000001T5-1Ltt") || fq.called("remove 1xdoOx-000000001T9-1Qmx") {
		t.Fatal(fq.calls)
	}
	if s, _ := e.srv.Store.Site(site.ID); s.Suspended {
		t.Fatal("site still stopped")
	}
	if !strings.Contains(read(), "shop.ro: site="+site.Slug+" gen=1 q=0") {
		t.Fatalf("outsites: %q", read())
	}
	if _, err := e.srv.Store.ActiveQuarantine(site.ID); err != store.ErrNotFound {
		t.Fatal("still in quarantine")
	}

	// Manual quarantine of a site the admin had stopped: released, it stays stopped.
	e.post("/sites/1/suspend", url.Values{"on": {"1"}})
	if _, body := e.post("/quarantine/add", url.Values{"site": {"1"}, "note": {"reclamație"}}); !strings.Contains(body, "Site-ul e în carantină") {
		t.Fatal(body)
	}
	<-done
	e.post("/quarantine/2/release", url.Values{"mail": {"deliver"}})
	if s, _ := e.srv.Store.Site(site.ID); !s.Suspended {
		t.Fatal("site was stopped before: must stay stopped")
	}

	// Server defaults.
	e.post("/quarantine/defaults", url.Values{"hour": {"10"}, "day": {"0"}, "rcpt": {"5"}, "tday": {"100"}})
	if !strings.Contains(read(), "hour=30 day=0 rcpt=0 tday=800") {
		t.Fatalf("site values must win: %q", read())
	}
	e.post("/sites/1/outmail", url.Values{})
	if !strings.Contains(read(), "hour=10 day=0 rcpt=5 tday=100") {
		t.Fatalf("defaults: %q", read())
	}
}
