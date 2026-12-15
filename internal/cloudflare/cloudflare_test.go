package cloudflare

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeCF keeps records in memory and implements the few endpoints we use.
type fakeCF struct {
	mu      sync.Mutex
	zones   map[string]string // name -> id
	records map[string]Record // id -> record
	next    int
}

func (f *fakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tok" {
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]string{{"message": "auth"}}})
		return
	}
	ok := func(res any) { json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res}) }
	p := r.URL.Path
	switch {
	case p == "/user/tokens/verify":
		ok(map[string]string{"status": "active"})
	case p == "/zones":
		if id, found := f.zones[r.URL.Query().Get("name")]; found {
			ok([]map[string]string{{"id": id, "name": r.URL.Query().Get("name")}})
		} else {
			ok([]any{})
		}
	case strings.HasSuffix(p, "/dns_records") && r.Method == http.MethodGet:
		var out []Record
		for _, rec := range f.records {
			if rec.Type == r.URL.Query().Get("type") && rec.Name == r.URL.Query().Get("name") {
				out = append(out, rec)
			}
		}
		ok(out)
	case strings.HasSuffix(p, "/dns_records") && r.Method == http.MethodPost:
		var rec Record
		json.NewDecoder(r.Body).Decode(&rec)
		f.next++
		rec.ID = string(rune('a' + f.next))
		f.records[rec.ID] = rec
		ok(rec)
	case strings.Contains(p, "/dns_records/"):
		id := p[strings.LastIndex(p, "/")+1:]
		if r.Method == http.MethodDelete {
			delete(f.records, id)
			ok(map[string]string{"id": id})
			return
		}
		var rec Record
		json.NewDecoder(r.Body).Decode(&rec)
		rec.ID = id
		f.records[id] = rec
		ok(rec)
	default:
		http.NotFound(w, r)
	}
}

func TestDNSFlow(t *testing.T) {
	f := &fakeCF{zones: map[string]string{"example.co.uk": "z1"}, records: map[string]Record{
		"manual": {ID: "manual", Type: "A", Name: "www.example.co.uk", Content: "9.9.9.9", Comment: "set by hand"},
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New("tok")
	c.BaseURL = srv.URL
	ctx := context.Background()

	if err := c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	zone, name, err := c.ZoneFor(ctx, "shop.example.co.uk")
	if err != nil || zone != "z1" || name != "example.co.uk" {
		t.Fatalf("zone = %q %q %v", zone, name, err)
	}
	if _, _, err := c.ZoneFor(ctx, "other.ro"); err != ErrNoZone {
		t.Fatalf("missing zone: %v", err)
	}
	if err := c.Upsert(ctx, "z1", "A", "example.co.uk", "1.2.3.4", true); err != nil {
		t.Fatal(err)
	}
	if err := c.Upsert(ctx, "z1", "A", "www.example.co.uk", "1.2.3.4", true); err != nil {
		t.Fatal(err)
	}
	if got := f.records["manual"]; got.Content != "1.2.3.4" || !got.Proxied {
		t.Fatalf("existing record not updated: %+v", got)
	}
	if len(f.records) != 2 {
		t.Fatalf("records = %d", len(f.records))
	}
	// Only hpanel-owned records go away. The updated record now carries
	// the marker, so both are removed.
	f.records["keep"] = Record{ID: "keep", Type: "A", Name: "example.co.uk", Content: "8.8.8.8"}
	if err := c.DeleteOwned(ctx, "z1", "example.co.uk"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.records["keep"]; !ok {
		t.Fatal("foreign record deleted")
	}
	c.Token = "bad"
	if err := c.Verify(ctx); err == nil {
		t.Fatal("bad token accepted")
	}
}

func TestEnsureLeavesForeignRecords(t *testing.T) {
	f := &fakeCF{zones: map[string]string{"exemplu.ro": "z1"}, records: map[string]Record{
		"g":   {ID: "g", Type: "MX", Name: "altul.ro", Content: "aspmx.l.google.com", Comment: ""},
		"ver": {ID: "ver", Type: "TXT", Name: "exemplu.ro", Content: "google-site-verification=x"},
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New("tok")
	c.BaseURL = srv.URL
	ctx := context.Background()
	prio := 10
	if err := c.Ensure(ctx, "z1", Record{Type: "MX", Name: "altul.ro", Content: "mail.host.ro", Priority: &prio}, nil); err != ErrForeign {
		t.Fatalf("foreign MX: %v", err)
	}
	spf := func(r Record) bool { return strings.HasPrefix(r.Content, "v=spf1") }
	if err := c.Ensure(ctx, "z1", Record{Type: "TXT", Name: "exemplu.ro", Content: "v=spf1 mx ~all"}, spf); err != nil {
		t.Fatal(err)
	}
	if err := c.Ensure(ctx, "z1", Record{Type: "TXT", Name: "exemplu.ro", Content: "v=spf1 mx ip4:1.2.3.4 ~all"}, spf); err != nil {
		t.Fatal(err)
	}
	var spfs []Record
	for _, r := range f.records {
		if r.Type == "TXT" && spf(r) {
			spfs = append(spfs, r)
		}
	}
	if len(spfs) != 1 || spfs[0].Content != "v=spf1 mx ip4:1.2.3.4 ~all" || spfs[0].Comment != Marker {
		t.Fatalf("spf records: %+v", spfs)
	}
	if err := c.DeleteOwnedTypes(ctx, "z1", "exemplu.ro", "TXT", "MX"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.records["ver"]; !ok || len(f.records) != 2 {
		t.Fatalf("deleted too much or too little: %+v", f.records)
	}
}
