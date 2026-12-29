package outmail

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseLog(t *testing.T) {
	b, err := os.ReadFile("testdata/exim-mainlog.txt") // Exim 4.97 with our config
	if err != nil {
		t.Fatal(err)
	}
	var evs []LogEvent
	for _, l := range strings.Split(string(b), "\n") {
		if ev, ok := ParseLog(l); ok {
			evs = append(evs, ev)
		}
	}
	find := func(kind, id string) LogEvent {
		t.Helper()
		for _, ev := range evs {
			if ev.Kind == kind && strings.HasPrefix(ev.ID, id) {
				return ev
			}
		}
		t.Fatalf("no %s %s", kind, id)
		return LogEvent{}
	}
	m := find(EvMeta, "1xicaT-000000007hJ")
	if m.Site != "shop" || m.NRcpt != 1 || m.Score == nil || *m.Score != 6.6 || m.HFrom != "contact@shop.ro" ||
		m.Script != "form.php" || m.Cwd != "/home/hp_shop/public_html" || m.Hold != "" || m.Trans {
		t.Fatalf("%+v", m)
	}
	in := find(EvIn, "1xicaT-000000007hJ")
	if in.User != "hp_shop" || in.Subject != `Ofertă nouă "azi" T=x` || in.Size != 459 || fmt.Sprint(in.To) != "[a@ex.com]" || in.Auth != "" {
		t.Fatalf("%+v", in)
	}
	if !find(EvMeta, "1xicaT-000000007hu").Trans {
		t.Fatal("transactional not seen")
	}
	if h := find(EvMeta, "1xicaU"); h.Hold != "spam scor 15.0" {
		t.Fatalf("%q", h.Hold)
	}
	if f := find(EvFailed, "1xicaT-000000007hS"); f.Rcpt != "block@ex.com" || f.Detail != "550 5.7.1 Message rejected as spam, IP listed in blocklist" {
		t.Fatalf("%+v", f)
	}
	if d := find(EvDefer, "1xicaT-000000007hZ"); d.Rcpt != "slow@ex.com" || d.Detail != "451 4.7.1 Try later" {
		t.Fatalf("%+v", d)
	}
	if b := find(EvIn, "1xicaT-000000007hW"); b.Sender != "" {
		t.Fatalf("bounce: %+v", b)
	}
	// The sender chooses the message id and the subject: neither may pass
	// for other fields.
	box := find(EvIn, "1xicaV")
	if box.Auth != "ana@shop.ro" || box.Subject != `Salut "tu" for me` || fmt.Sprint(box.To) != "[x@ex.com y@ex.com]" {
		t.Fatalf("%+v", box)
	}
	if f := find(EvFailed, "1xicaV"); f.Rcpt != "x@ex.com" || f.Detail != "Unrouteable address" {
		t.Fatalf("%+v", f)
	}
	if l := find(EvLimit, ""); l.Auth != "ana@shop.ro" {
		t.Fatalf("%+v", l)
	}
	find(EvRemoved, "1xicaU")
	for _, l := range []string{"", "x", "2026-12-29 19:10:16 Start queue run: pid=1", "2026-12-29 19:10:16 1xicaT-000000007hJ-0Fh8 Message is frozen",
		"2026-12-29 19:10:16 1xicaT-000000007hJ-0Fh8", "2026-99-29 19:10:16 1xicaT-000000007hJ-0Fh8 Completed"} {
		if _, ok := ParseLog(l); ok {
			t.Fatalf("accepted %q", l)
		}
	}
}

func FuzzParseLog(f *testing.F) {
	b, _ := os.ReadFile("testdata/exim-mainlog.txt")
	for _, l := range strings.Split(string(b), "\n") {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, l string) { ParseLog(l) })
}

func TestLogReader(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mainlog")
	app := func(path, s string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	all := func(r *LogReader) string {
		t.Helper()
		var out []string
		for {
			l, more, err := r.Next()
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, l...)
			if !more {
				return strings.Join(out, ",")
			}
		}
	}
	r := &LogReader{Path: p}
	if _, _, err := r.Next(); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	app(p, "1\n2\nhal")
	if s := all(r); s != "1,2" {
		t.Fatal(s)
	}
	app(p, "f\n")
	if s := all(r); s != "half" {
		t.Fatal(s)
	}
	// Rotated while the panel was off: the rest of the old file, then the new.
	app(p, "old\n")
	pos := r.Pos
	r.Close()
	os.Rename(p, p+".1")
	app(p, "new\n")
	r = &LogReader{Path: p, Pos: pos}
	if s := all(r) + "," + all(r); s != "old,new" { // the next pass finds the new file
		t.Fatal(s)
	}
	if s := all(r); s != "" {
		t.Fatal(s)
	}
	// Truncated in place.
	os.Truncate(p, 0)
	app(p, "t\n")
	if s := all(r); s != "t" {
		t.Fatal(s)
	}
	// Longer than a chunk.
	app(p, strings.Repeat("0123456789\n", 60000))
	if s := all(r); strings.Count(s, "0123456789") != 60000 {
		t.Fatal("lines lost")
	}
}

func TestAnalyze(t *testing.T) {
	now := time.Now()
	own := func(d string) bool { return d == "shop.ro" }
	ago := now.Add(-10 * time.Minute)
	score := func(f float64) *float64 { return &f }
	mails := func(n int, f func(i int, m *SentMail)) []SentMail {
		var l []SentMail
		for i := range n {
			m := SentMail{At: ago, Subject: "Comanda", HFrom: "contact@shop.ro", NRcpt: 1, Score: score(6.6),
				Rcpts: []SentRcpt{{Addr: fmt.Sprintf("c%d@ex.com", i), State: "sent"}}}
			f(i, &m)
			l = append(l, m)
		}
		return l
	}
	for _, c := range []struct {
		name   string
		mails  []SentMail
		base   Baseline
		level  string
		reason string
	}{
		{"nothing", nil, Baseline{}, "", ""},
		{"normal shop", mails(20, func(int, *SentMail) {}), Baseline{Days: 7, PerDay: 20}, "", ""},
		{"alerts to one address", mails(200, func(_ int, m *SentMail) { m.Rcpts[0].Addr = "eu@shop.ro" }), Baseline{}, "", ""},
		{"invoices", mails(500, func(i int, m *SentMail) { m.Subject, m.Trans = fmt.Sprintf("Factura %d", i), true }), Baseline{Days: 7, PerDay: 10}, "", ""},
		{"mass mail", mails(150, func(i int, m *SentMail) { m.Subject = fmt.Sprintf("Oferta %d", i) }), Baseline{}, LevelSuspect, "„oferta #”"},
		{"a few dead addresses", mails(30, func(i int, m *SentMail) {
			m.Subject = fmt.Sprint(i)
			if i < 12 {
				m.Rcpts[0].State, m.Rcpts[0].Detail = "failed", "550 5.1.1 User unknown"
			}
			m.At = now.Add(-5 * time.Hour)
		}), Baseline{}, LevelSuspect, "adrese inexistente"},
		{"spam run", mails(120, func(i int, m *SentMail) {
			if i%4 == 0 {
				m.Rcpts[0].State, m.Rcpts[0].Detail = "failed", "550 5.7.1 rejected as spam"
			}
		}), Baseline{}, LevelSpam, "refuzați de serverele lor ca spam"},
		{"spam content", mails(40, func(_ int, m *SentMail) { m.Score, m.HFrom = score(12), "bank@bank.example" }), Baseline{}, LevelSpam, "conținut de spam"},
		{"mailbox over its limit", []SentMail{{At: ago, Limit: 5, HFrom: "ana@shop.ro"}}, Baseline{}, LevelSuspect, "limita pe oră a căsuței"},
	} {
		v := Analyze(now, c.mails, c.base, own)
		if v.Level != c.level || c.reason != "" && !strings.Contains(strings.Join(v.Reasons, "\n"), c.reason) {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
}

// Automatic quarantine stops a whole site, so a legitimate newsletter or a
// contact form that uses the visitor's address must not be enough for it.
func TestAnalyzeVolumeAloneIsNotSpam(t *testing.T) {
	now := time.Now()
	var l []SentMail
	for i := range 5000 {
		l = append(l, SentMail{At: now.Add(-time.Minute), Subject: "Noutăți", HFrom: "x@other.example", NRcpt: 1, Rcpts: []SentRcpt{{Addr: fmt.Sprint(i, "@ex.com"), State: "sent"}}})
	}
	v := Analyze(now, l, Baseline{Days: 7, PerDay: 1}, func(string) bool { return false })
	if v.Level != LevelSuspect || len(v.Reasons) != 3 {
		t.Fatalf("%+v", v)
	}
}
