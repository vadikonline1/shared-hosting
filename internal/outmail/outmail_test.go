package outmail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRender(t *testing.T) {
	b, err := Render([]Entry{
		{Slug: "shop", User: "hp_shop", Domain: "shop.ro", Gen: 2, Quarantined: true,
			Limits: Limits{PerHour: 100, PerDay: 500, MaxRcpt: 20, TransDay: 2000}, TransSenders: []string{"facturi@shop.ro", "rezervari@shop.ro"}},
		{Slug: "blog", Domain: "blog.ro"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "# hpanel: limite pentru e-mailul trimis de site-uri (scris de panel)\n" +
		"blog.ro: site=blog gen=0 q=0 hour=0 day=0 rcpt=0 tday=0\n" +
		"hp_shop: site=shop gen=2 q=1 hour=100 day=500 rcpt=20 tday=2000 trans=facturi@shop.ro,rezervari@shop.ro\n" +
		"shop.ro: site=shop gen=2 q=1 hour=100 day=500 rcpt=20 tday=2000 trans=facturi@shop.ro,rezervari@shop.ro\n"
	if string(b) != want {
		t.Fatalf("got\n%s\nwant\n%s", b, want)
	}
	for _, bad := range []Entry{
		{Slug: "x y", Domain: "a.ro"},
		{Slug: "a", Domain: "a.ro\nevil: site=x"},
		{Slug: "a", Domain: "a.ro", User: "root:x"},
		{Slug: "a", Domain: "a.ro", TransSenders: []string{"a b@c.ro"}},
		{Slug: "a", Domain: "a.ro", Limits: Limits{PerHour: -1}},
	} {
		if _, err := Render([]Entry{bad}); err == nil {
			t.Errorf("%+v: expected error", bad)
		}
	}
}

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, []Entry{{Slug: "a", Domain: "a.ro"}}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "outsites"))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
}

func TestParseSenders(t *testing.T) {
	got, err := ParseSenders("Facturi@Shop.ro, rezervari@shop.ro\nfacturi@shop.ro")
	if err != nil || strings.Join(got, ",") != "facturi@shop.ro,rezervari@shop.ro" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"nu-e-adresa", "a@b", "x@y.ro:z", "a..b@c.ro"} {
		if _, err := ParseSenders(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

// The testdata files are real output of Exim 4.97 with the hpanel ACLs.
func fakeExim(t *testing.T, calls *[]string) func(context.Context, ...string) ([]byte, error) {
	bp, _ := os.ReadFile("testdata/exim-bp.txt")
	mvh, _ := os.ReadFile("testdata/exim-mvh.txt")
	return func(_ context.Context, args ...string) ([]byte, error) {
		*calls = append(*calls, strings.Join(args, " "))
		switch args[0] {
		case "-bp":
			return bp, nil
		case "-Mvh":
			return mvh, nil
		case "-Mvb":
			return []byte(args[1] + "-D\nCorpul mesajului\n"), nil
		}
		return nil, nil
	}
}

func TestQueue(t *testing.T) {
	var calls []string
	q := &Queue{Run: fakeExim(t, &calls)}
	all := ParseQueue(mustRead(t, "testdata/exim-bp.txt"))
	if len(all) < 10 || all[0].ID != "1xdoOq-000000001SD-2vRh" || all[0].From != "hp_shop@vm.test" || all[0].To[0] != "client@example.com" || all[0].Frozen {
		t.Fatalf("parse: %+v", all[0])
	}
	list, err := q.Frozen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("no frozen messages")
	}
	h := list[0]
	if !h.Frozen || h.Site != "shop" || h.Hold != "carantina" || h.HoldKind() != "carantina" || h.Subject != "in carantina" || h.HFrom != "facturi@shop.test" {
		t.Fatalf("%+v", h)
	}
	_, hdr, body, err := q.View(context.Background(), h.ID)
	if err != nil || body != "Corpul mesajului\n" || !strings.Contains(hdr, "Subject: in carantina") || strings.Contains(hdr, "-ident") ||
		!strings.Contains(hdr, "Received: from hp_shop by vm.test") || !strings.Contains(hdr, "\tid 1xdoP4") {
		t.Fatalf("%v %q %q", err, hdr, body)
	}
	calls = nil
	if err := q.Remove(context.Background(), h.ID); err == nil {
		t.Fatal("removed without root")
	}
	asked := ""
	q.Ask = func(action string, ids []string) error { asked = action + " " + strings.Join(ids, " "); return nil }
	q.Wait = time.Millisecond
	// Still held: an error, never a silent "done".
	if err := q.Remove(context.Background(), h.ID); err == nil || asked != "remove "+h.ID {
		t.Fatal(err, asked)
	}
	run := q.Run
	q.Run = func(context.Context, ...string) ([]byte, error) { return nil, nil }
	if err := q.Deliver(context.Background(), h.ID, h.ID); err != nil || asked != "deliver "+h.ID+" "+h.ID {
		t.Fatal(err, asked)
	}
	q.Run = run
	if err := q.Remove(context.Background(), "-bh 1.2.3.4"); err == nil {
		t.Fatal("bad id accepted")
	}
	if (Held{Hold: "limita-ora 4.0 pe oră"}).HoldKind() != "limita-ora" {
		t.Fatal("kind")
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
