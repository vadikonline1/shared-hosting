package dnszone

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	ok := []Record{
		{Name: "@", Type: "A", Content: "203.0.113.7"},
		{Name: "www", Type: "aaaa", Content: "2001:db8::1"},
		{Name: "blog", Type: "CNAME", Content: "host.example.net."},
		{Name: "@", Type: "MX", Content: "mail.ex.ro", Priority: 10},
		{Name: "@", Type: "TXT", Content: `v=spf1 a mx "quoted" -all`},
		{Name: "@", Type: "CAA", Content: `0 issue "letsencrypt.org"`},
		{Name: "_sip._tcp", Type: "SRV", Content: "5 5060 sip.ex.ro", Priority: 10},
		{Name: "*.app", Type: "A", Content: "203.0.113.7"},
		{Name: "x.ex.ro", Type: "A", Content: "203.0.113.7"},
	}
	for _, r := range ok {
		if err := r.Check("ex.ro"); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	bad := []Record{
		{Name: "@", Type: "A", Content: "2001:db8::1"},
		{Name: "@", Type: "CNAME", Content: "x.ro"},
		{Name: "a b", Type: "A", Content: "1.2.3.4"},
		{Name: "x", Type: "NS", Content: "ns.evil.ro"},
		{Name: "x", Type: "SOA", Content: "x"},
		{Name: "x", Type: "TXT", Content: "line\nbreak"},
		{Name: "x", Type: "TXT", Content: ""},
		{Name: "x", Type: "MX", Content: "a;b"},
		{Name: "x", Type: "CAA", Content: `0 issue "a"; rm`},
		{Name: "x", Type: "A", Content: "1.2.3.4", TTL: 5},
		{Name: "a.*", Type: "A", Content: "1.2.3.4"},
		{Name: "x", Type: "SRV", Content: "5 99999 t.ro"},
		{Name: "x", Type: "A", Content: "1.2.3.4\n@ IN NS evil."},
	}
	for _, r := range bad {
		if err := r.Check("ex.ro"); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	if FQDN("other.ro", "ex.ro") != "other.ro.ex.ro" {
		t.Fatal("names outside the zone must stay inside it")
	}
}

func TestConflicts(t *testing.T) {
	ex := []Record{{Name: "www.ex.ro", Type: "A", Content: "1.2.3.4"}}
	if Conflicts(Record{Name: "www.ex.ro", Type: "CNAME", Content: "x.ro"}, ex) == nil {
		t.Fatal("CNAME next to A accepted")
	}
	if Conflicts(Record{Name: "www.ex.ro", Type: "A", Content: "1.2.3.4"}, ex) == nil {
		t.Fatal("duplicate accepted")
	}
	if Conflicts(Record{Name: "www.ex.ro", Type: "A", Content: "1.2.3.5"}, ex) != nil {
		t.Fatal("second A refused")
	}
}

func TestSerial(t *testing.T) {
	d := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if s := NextSerial(0, d); s != 2026121600 {
		t.Fatal(s)
	}
	if s := NextSerial(2026121600, d); s != 2026121601 {
		t.Fatal(s)
	}
	if s := NextSerial(2026121699, d); s != 2026121700 {
		t.Fatal(s) // overflow of the day counter just moves on
	}
}

func sample() Zone {
	recs := []Record{
		{Name: "@", Type: "A", Content: "203.0.113.7"},
		{Name: "www", Type: "A", Content: "203.0.113.7"},
		{Name: "ns1", Type: "A", Content: "203.0.113.7"},
		{Name: "@", Type: "MX", Content: "panel.host.ro", Priority: 10},
		{Name: "@", Type: "TXT", Content: "v=spf1 a mx ip4:203.0.113.7 -all"},
		{Name: "hpanel._domainkey", Type: "TXT", Content: "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 400)},
		{Name: "@", Type: "CAA", Content: `0 issue "letsencrypt.org"`},
		{Name: "_sip._tcp", Type: "SRV", Content: "5 5060 sip.ex.ro", Priority: 10},
	}
	for i := range recs {
		if err := recs[i].Check("ex.ro"); err != nil {
			panic(err)
		}
	}
	return Zone{Origin: "ex.ro", Serial: 2026121600, NS: []string{"ns1.ex.ro", "ns2.host.ro"}, Records: recs}
}

func TestRenderNamedCheckzone(t *testing.T) {
	out := string(Render(sample()))
	if !strings.Contains(out, `p=`+strings.Repeat("A", 255-len("v=DKIM1; k=rsa; p="))+`" "A`) {
		t.Fatalf("long TXT not split:\n%s", out)
	}
	if _, err := exec.LookPath("named-checkzone"); err != nil {
		t.Skip("named-checkzone not installed")
	}
	p := filepath.Join(t.TempDir(), "z")
	os.WriteFile(p, []byte(out), 0o644)
	ck, _, _ := Commands()
	if err := ck(context.Background(), "ex.ro", p); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if Hash(sample()) != Hash(Zone{Origin: "ex.ro", Serial: 1, NS: sample().NS, Records: sample().Records}) {
		t.Fatal("hash depends on the serial")
	}
}

func TestWriteApply(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "dst")
	w := &Writer{Dir: src, Trigger: filepath.Join(d, "trigger")}
	z2 := Zone{Origin: "b.ro", Serial: 1, NS: []string{"ns1.b.ro"}, Records: []Record{{Name: "ns1.b.ro", Type: "A", Content: "203.0.113.7", TTL: 3600}}}
	if err := w.Write([]Zone{sample(), z2}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(w.Trigger); err != nil {
		t.Fatal("trigger not touched")
	}
	var reloads int
	bad := map[string]bool{}
	a := &Applier{Src: src, Dst: dst, Gid: -1, StatusGid: -1, Status: filepath.Join(d, "status.json"),
		CheckZone: func(_ context.Context, origin, path string) error {
			if bad[origin] {
				return errors.New("zone broken")
			}
			if b, _ := os.ReadFile(path); !strings.Contains(string(b), "SOA") {
				return errors.New("no SOA")
			}
			return nil
		},
		Reload: func(context.Context) error { reloads++; return nil },
	}
	if err := a.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(filepath.Join(dst, "zones.conf"))
	if !strings.Contains(string(conf), `zone "ex.ro"`) || !strings.Contains(string(conf), `zone "b.ro"`) || reloads != 1 {
		t.Fatalf("conf:\n%s", conf)
	}

	// A broken update keeps the old copy; a broken new zone stays out.
	bad["ex.ro"], bad["c.ro"] = true, true
	w.Write([]Zone{sample(), {Origin: "c.ro", Serial: 1}})
	a.Apply(context.Background())
	conf, _ = os.ReadFile(filepath.Join(dst, "zones.conf"))
	if !strings.Contains(string(conf), `zone "ex.ro"`) || strings.Contains(string(conf), `"c.ro"`) || strings.Contains(string(conf), `"b.ro"`) {
		t.Fatalf("conf after broken update:\n%s", conf)
	}
	if _, err := os.Stat(filepath.Join(dst, "b.ro.zone")); err == nil {
		t.Fatal("removed zone file kept")
	}
	st := ReadStatus(a.Status)
	if !strings.Contains(st.Zones["ex.ro"], "anterioară") || st.Zones["c.ro"] != "zone broken" {
		t.Fatalf("status %+v", st)
	}

	// The panel cannot point root at other files or inject config.
	os.WriteFile(filepath.Join(src, "zones.json"), []byte(`{"zones":["../../etc","x.ro\"; } ; include \"/etc/shadow","ex.ro"]}`), 0o644)
	os.Remove(filepath.Join(src, "ex.ro.zone"))
	os.Symlink("/etc/passwd", filepath.Join(src, "ex.ro.zone"))
	bad["ex.ro"] = false
	a.Apply(context.Background())
	conf, _ = os.ReadFile(filepath.Join(dst, "zones.conf"))
	if strings.Contains(string(conf), "shadow") || strings.Contains(string(conf), "etc\"") {
		t.Fatalf("injected:\n%s", conf)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "ex.ro.zone")); strings.Contains(string(b), "root:") {
		t.Fatal("symlink followed")
	}

	// A failing configuration check restores the previous zones.conf.
	before, _ := os.ReadFile(filepath.Join(dst, "zones.conf"))
	a.CheckConf = func(context.Context) error { return errors.New("bad conf") }
	w.Write([]Zone{sample(), z2})
	if err := a.Apply(context.Background()); err == nil {
		t.Fatal("conf failure not reported")
	}
	after, _ := os.ReadFile(filepath.Join(dst, "zones.conf"))
	if string(before) != string(after) {
		t.Fatal("zones.conf not restored")
	}
}
