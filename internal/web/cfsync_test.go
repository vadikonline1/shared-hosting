package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// cfServer behaves like Cloudflare's DNS API: ids, quoted texts, data for
// SRV and CAA, CNAME exclusivity, refused duplicates, pages.
type cfServer struct {
	mu    sync.Mutex
	t     *testing.T
	zones map[string]string // name -> id
	recs  map[string]map[string]any
	n     int
	clock time.Time
	down  bool
	calls map[string]int              // by method
	rules map[string][]map[string]any // by zone and phase
	set   map[string]string           // zone settings
	deny  string                      // paths the token has no permission for
}

func (f *cfServer) fail(w http.ResponseWriter, status, code int, msg string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": code, "message": msg}}})
}

func (f *cfServer) stamp(r map[string]any) {
	f.clock = f.clock.Add(time.Millisecond)
	r["modified_on"] = f.clock.Format(time.RFC3339Nano)
	d, _ := r["data"].(map[string]any)
	switch r["type"] {
	case "SRV":
		r["content"] = fmt.Sprintf("%v %v %v", d["weight"], d["port"], d["target"])
		r["priority"] = d["priority"]
	case "CAA":
		r["content"] = fmt.Sprintf("%v %v %q", d["flags"], d["tag"], d["value"])
	}
	if r["proxied"] == true {
		r["ttl"] = 1
	}
}

func (f *cfServer) clash(id string, r map[string]any) string {
	addr := func(t any) bool { return t == "A" || t == "AAAA" || t == "CNAME" }
	for k, o := range f.recs {
		if k == id || o["zone"] != r["zone"] || o["name"] != r["name"] {
			continue
		}
		if addr(o["type"]) && addr(r["type"]) && (o["type"] == "CNAME" || r["type"] == "CNAME") {
			return "An A, AAAA, or CNAME record with that host already exists."
		}
		if o["type"] == r["type"] && fmt.Sprint(o["content"], o["data"]) == fmt.Sprint(r["content"], r["data"]) {
			return "An identical record already exists."
		}
	}
	return ""
}

func (f *cfServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[r.Method]++
	if f.down {
		f.fail(w, 503, 0, "down")
		return
	}
	ok := func(res any, pages int) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res, "result_info": map[string]int{"total_pages": pages}})
	}
	q := r.URL.Query()
	if r.URL.Path == "/user/tokens/verify" {
		ok(map[string]string{"status": "active"}, 1)
		return
	}
	if f.deny != "" && strings.Contains(r.URL.Path, f.deny) {
		f.fail(w, 403, 10000, "Authentication error")
		return
	}
	if r.URL.Path == "/zones" && !q.Has("name") {
		out := []any{}
		for n, id := range f.zones {
			out = append(out, map[string]any{"id": id, "name": n, "status": "active", "plan": map[string]string{"legacy_id": "free"}})
		}
		ok(out, 1)
		return
	}
	if strings.Contains(r.URL.Path, "/rulesets/") || strings.Contains(r.URL.Path, "/settings/") || strings.HasSuffix(r.URL.Path, "/purge_cache") {
		f.zoneAPI(w, r, ok)
		return
	}
	if r.URL.Path == "/zones" {
		if id := f.zones[q.Get("name")]; id != "" {
			ok([]any{map[string]string{"id": id, "name": q.Get("name")}}, 1)
		} else {
			ok([]any{}, 1)
		}
		return
	}
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // zones Z dns_records [ID]
	zone, id := p[1], ""
	if len(p) > 3 {
		id = p[3]
		if o := f.recs[id]; o == nil || o["zone"] != zone {
			f.fail(w, 404, 81044, "Record does not exist.")
			return
		}
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	switch {
	case r.Method == "GET" && id != "":
		ok(f.recs[id], 1)
	case r.Method == "GET":
		out := []any{}
		for i := 1; i <= f.n; i++ {
			o := f.recs["r"+strconv.Itoa(i)]
			if o == nil || o["zone"] != zone || q.Has("type") && (o["type"] != q.Get("type") || o["name"] != q.Get("name")) {
				continue
			}
			out = append(out, o)
		}
		pages := (len(out) + 2) / 3 // three a page
		if q.Has("page") {
			n, _ := strconv.Atoi(q.Get("page"))
			out = out[min(len(out), (n-1)*3):min(len(out), n*3)]
		}
		ok(out, pages)
	case r.Method == "DELETE":
		delete(f.recs, id)
		ok(map[string]string{"id": id}, 1)
	default:
		o := map[string]any{"comment": nil, "proxied": false}
		if r.Method == "PATCH" {
			for k, v := range f.recs[id] {
				o[k] = v
			}
		}
		for k, v := range body {
			o[k] = v
		}
		o["zone"] = zone
		if o["content"] == "255.255.255.255" {
			f.fail(w, 400, 9005, "Content for A record is invalid.")
			return
		}
		if msg := f.clash(id, o); msg != "" {
			f.fail(w, 400, 81053, msg)
			return
		}
		if id == "" {
			f.n++
			id = "r" + strconv.Itoa(f.n)
		}
		o["id"] = id
		f.stamp(o)
		f.recs[id] = o
		ok(o, 1)
	}
}

// zoneAPI is the part with rulesets, settings and the cache. The ruleset id
// is "rs-" and the phase.
func (f *cfServer) zoneAPI(w http.ResponseWriter, r *http.Request, ok func(any, int)) {
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	if f.rules == nil {
		f.rules = map[string][]map[string]any{}
	}
	if p[2] == "purge_cache" {
		f.calls["purge"]++
		ok(nil, 1)
		return
	}
	if p[2] == "settings" {
		if r.Method == "PATCH" {
			f.set[p[3]] = body["value"].(string)
		}
		ok(map[string]any{"id": p[3], "value": f.set[p[3]]}, 1)
		return
	}
	limits := map[string]int{"http_request_firewall_custom": 5, "http_ratelimit": 1}
	check := func(phase string, list []map[string]any) bool {
		if n := limits[phase]; n > 0 && len(list) > n {
			f.fail(w, 400, 20217, "exceeded maximum number of rules")
			return false
		}
		for _, x := range list {
			if len(x["expression"].(string)) > 4096 {
				f.fail(w, 400, 20127, "expression too long")
				return false
			}
		}
		return true
	}
	if p[3] == "phases" { // zones Z rulesets phases P entrypoint
		key := p[1] + " " + p[4]
		if r.Method == "GET" {
			if f.rules[key] == nil {
				f.fail(w, 404, 10003, "could not find entrypoint ruleset")
				return
			}
			ok(map[string]any{"id": "rs-" + p[4], "rules": f.rules[key]}, 1)
			return
		}
		list := []map[string]any{}
		for _, x := range body["rules"].([]any) {
			f.n++
			o := x.(map[string]any)
			o["id"] = "u" + strconv.Itoa(f.n)
			list = append(list, o)
		}
		if check(p[4], list) {
			f.rules[key] = list
			ok(map[string]any{"id": "rs-" + p[4], "rules": list}, 1)
		}
		return
	}
	phase := strings.TrimPrefix(p[3], "rs-")
	key := p[1] + " " + phase
	list := []map[string]any{}
	for _, x := range f.rules[key] {
		if len(p) < 6 || x["id"] != p[5] {
			list = append(list, x)
		} else if r.Method == "PATCH" {
			body["id"] = p[5]
			list = append(list, body)
		}
	}
	if r.Method == "POST" {
		f.n++
		body["id"] = "u" + strconv.Itoa(f.n)
		list = append(list, body)
	}
	if check(phase, list) {
		f.rules[key] = list
		ok(map[string]any{"id": p[3]}, 1)
	}
}

// put creates or changes a record as somebody would in the dashboard.
func (f *cfServer) put(id, typ, name, content string, extra ...any) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.recs[id]
	if o == nil {
		f.n++
		id = "r" + strconv.Itoa(f.n)
		o = map[string]any{"id": id, "zone": "z1", "ttl": 1, "proxied": false}
		f.recs[id] = o
	}
	o["type"], o["name"], o["content"] = typ, name, content
	for i := 0; i+1 < len(extra); i += 2 {
		o[extra[i].(string)] = extra[i+1]
	}
	f.stamp(o)
	return id
}

func (f *cfServer) del(id string) { f.mu.Lock(); delete(f.recs, id); f.mu.Unlock() }

// find is the id and content of the record of a type at a name.
func (f *cfServer) find(typ, name string) (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, content := "", ""
	for k, o := range f.recs {
		if o["type"] == typ && o["name"] == name {
			if id != "" {
				f.t.Fatalf("two %s at %s", typ, name)
			}
			id, content = k, fmt.Sprint(o["content"])
		}
	}
	return id, content
}

type cfEnv struct {
	*env
	cf   *cfServer
	zone func() string // the BIND zone of ex.ro
}

func newCFEnv(t *testing.T) *cfEnv {
	e := &cfEnv{env: newEnv(t), cf: &cfServer{t: t, zones: map[string]string{"ex.ro": "z1"}, recs: map[string]map[string]any{},
		calls: map[string]int{}, clock: time.Now(), set: map[string]string{"ssl": "flexible", "min_tls_version": "1.0", "always_use_https": "off", "security_level": "medium"}}}
	ts := httptest.NewServer(e.cf)
	t.Cleanup(ts.Close)
	m := e.srv.Sites
	m.DNS = func(tok string) sites.DNSProvider {
		c := cloudflare.New(tok)
		c.BaseURL = ts.URL
		return c
	}
	d := t.TempDir()
	m.LocalDNS = &dnszone.Writer{Dir: filepath.Join(d, "zones"), Trigger: filepath.Join(d, "dns-reload")}
	e.zone = func() string { b, _ := os.ReadFile(filepath.Join(d, "zones", "ex.ro.zone")); return string(b) }
	e.login()
	e.get("/settings")
	e.post("/settings", url.Values{"section": {"cloudflare"}, "cf_token": {"tok-1234567890"}})
	return e
}

// sync is what the loop does regularly.
func (e *cfEnv) sync() string {
	e.t.Helper()
	msg, err := e.srv.Sites.SyncAllCF(e.t.Context(), false)
	if err != nil {
		e.t.Fatal(err)
	}
	return msg
}

func (e *cfEnv) settled() {
	e.t.Helper()
	before := e.cf.calls["POST"] + e.cf.calls["PATCH"] + e.cf.calls["DELETE"]
	if msg := e.sync(); !strings.Contains(msg, "sunt la fel") {
		e.t.Fatalf("still syncing: %s", msg)
	}
	if n := e.cf.calls["POST"] + e.cf.calls["PATCH"] + e.cf.calls["DELETE"]; n != before {
		e.t.Fatal("writes without a change")
	}
}

func (e *cfEnv) rec(typ, name string) (id int64, content string) {
	list, _ := e.srv.Store.DNSRecords(1)
	for _, r := range list {
		if r.Type == typ && r.Name == name {
			return r.ID, r.Content
		}
	}
	return 0, ""
}

func (e *cfEnv) want(typ, name, content string) {
	e.t.Helper()
	if _, c := e.cf.find(typ, name); c != content {
		e.t.Fatalf("Cloudflare %s %s: %q, want %q", typ, name, c, content)
	}
}

func TestCFSyncBothWays(t *testing.T) {
	e := newCFEnv(t)
	// In Cloudflare before the site: a page of each kind.
	e.cf.put("", "TXT", "ex.ro", `"google-site-verification=abc"`)
	e.cf.put("", "MX", "ex.ro", "aspmx.l.google.com", "priority", 1)
	e.cf.put("", "SRV", "_sip._tcp.ex.ro", "", "data", map[string]any{"priority": 10, "weight": 5, "port": 5060, "target": "sip.ex.ro"})
	e.cf.put("", "CAA", "ex.ro", "", "data", map[string]any{"flags": 0, "tag": "issue", "value": "letsencrypt.org"})
	e.cf.put("", "CNAME", "shop.ex.ro", "shops.myshopify.com", "proxied", true)
	e.cf.put("", "NS", "delegat.ex.ro", "ns1.alt.ro")
	e.cf.put("", "TXT", "_acme-challenge.ex.ro", `"xyz"`)
	e.cf.put("", "TXT", "alt.altul.ro", "in alta zona", "zone", "z2")

	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	e.want("A", "ex.ro", "203.0.113.7")
	e.want("A", "www.ex.ro", "203.0.113.7")
	if list, _ := e.srv.Store.DNSRecords(1); len(list) != 5 {
		t.Fatalf("taken over: %+v", list)
	}
	if _, c := e.rec("SRV", "_sip._tcp.ex.ro"); c != "5 5060 sip.ex.ro" {
		t.Fatalf("SRV %q", c)
	}
	e.settled()
	e.post("/sites/1/dns/local", url.Values{"on": {"1"}})
	for _, w := range []string{"MX\t1 aspmx.l.google.com.", `"google-site-verification=abc"`, "SRV\t10 5 5060 sip.ex.ro.",
		"shop.ex.ro.\t300\tIN\tCNAME", `CAA	0 issue "letsencrypt.org"`, "www.ex.ro.\t3600\tIN\tA\t203.0.113.7"} {
		if !strings.Contains(e.zone(), w) {
			t.Fatalf("local zone without %q:\n%s", w, e.zone())
		}
	}
	if strings.Contains(e.zone(), "_acme") || strings.Contains(e.zone(), "ns1.alt.ro") {
		t.Fatalf("%s", e.zone())
	}
	if _, body := e.get("/sites/1"); !strings.Contains(body, "shops.myshopify.com") || !strings.Contains(body, "1 înregistrări de alte tipuri") {
		t.Fatal("DNS tab")
	}

	// Panel -> Cloudflare at once: added, changed, deleted.
	if _, body := e.post("/sites/1/dns/records", url.Values{"name": {"api"}, "type": {"A"}, "content": {"198.51.100.1"}, "proxied": {"1"}}); !strings.Contains(body, "adăugată") {
		t.Fatal("add")
	}
	e.want("A", "api.ex.ro", "198.51.100.1")
	cid, _ := e.cf.find("A", "api.ex.ro")
	if r := e.cf.recs[cid]; r["proxied"] != true || r["comment"] != cloudflare.UserMarker {
		t.Fatalf("%v", r)
	}
	id, _ := e.rec("A", "api.ex.ro")
	if _, body := e.get(fmt.Sprintf("/sites/1?edit=%d", id)); !strings.Contains(body, `>198.51.100.1</textarea>`) {
		t.Fatal("edit form")
	}
	e.post(fmt.Sprintf("/sites/1/dns/records/%d", id), url.Values{"name": {"api"}, "type": {"A"}, "content": {"198.51.100.2"}, "ttl": {"600"}})
	e.want("A", "api.ex.ro", "198.51.100.2")
	if now, _ := e.cf.find("A", "api.ex.ro"); now != cid || fmt.Sprint(e.cf.recs[cid]["ttl"]) != "600" {
		t.Fatalf("not changed in place: %v", e.cf.recs[cid])
	}
	e.post(fmt.Sprintf("/sites/1/dns/records/%d", id), url.Values{"name": {"api"}, "type": {"CNAME"}, "content": {"x.ro"}})
	e.want("CNAME", "api.ex.ro", "x.ro")
	e.want("A", "api.ex.ro", "")
	e.settled()
	e.post(fmt.Sprintf("/sites/1/dns/records/%d/delete", id), url.Values{})
	e.want("CNAME", "api.ex.ro", "")
	e.settled()

	// Cloudflare -> panel: added, changed, deleted, and into the local zone.
	blog := e.cf.put("", "A", "blog.ex.ro", "192.0.2.1")
	e.sync()
	if !strings.Contains(e.zone(), "blog.ex.ro.\t300\tIN\tA\t192.0.2.1") {
		t.Fatalf("%s", e.zone())
	}
	e.cf.put(blog, "A", "blog.ex.ro", "192.0.2.2", "ttl", 120)
	e.sync()
	if !strings.Contains(e.zone(), "blog.ex.ro.\t120\tIN\tA\t192.0.2.2") || strings.Contains(e.zone(), "192.0.2.1\n") {
		t.Fatalf("%s", e.zone())
	}
	e.cf.del(blog)
	e.sync()
	if strings.Contains(e.zone(), "blog.ex.ro") {
		t.Fatalf("%s", e.zone())
	}
	e.settled()

	// Local DNS off keeps what is in Cloudflare.
	e.post("/sites/1/dns/local", url.Values{"on": {"0"}})
	e.settled()
	e.want("MX", "ex.ro", "aspmx.l.google.com")

	// The site goes with its records, not with those made in Cloudflare.
	e.post("/sites/1/dns/records", url.Values{"name": {"mine"}, "type": {"TXT"}, "content": {`a "b" \c`}})
	e.want("TXT", "mine.ex.ro", `"a \"b\" \\c"`)
	e.post("/sites/1/delete", url.Values{"confirm": {"ex.ro"}})
	e.want("A", "ex.ro", "")
	e.want("TXT", "mine.ex.ro", "")
	e.want("CNAME", "shop.ex.ro", "shops.myshopify.com")
}

// Records the panel makes itself, changed or deleted in Cloudflare.
func TestCFSyncAutomaticRecords(t *testing.T) {
	e := newCFEnv(t)
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	e.post("/sites/1/dns/local", url.Values{"on": {"1"}})

	// The proxy choice is Cloudflare's; the record stays the panel's.
	www, _ := e.cf.find("A", "www.ex.ro")
	e.cf.put(www, "A", "www.ex.ro", "203.0.113.7", "proxied", true)
	e.sync()
	if n, _ := e.rec("A", "www.ex.ro"); n != 0 {
		t.Fatal("released for the proxy")
	}
	// A new server address reaches both, and the proxy stays.
	e.post("/settings", url.Values{"section": {"ip"}, "public_ip": {"203.0.113.8"}})
	e.sync()
	e.want("A", "ex.ro", "203.0.113.8")
	e.want("A", "www.ex.ro", "203.0.113.8")
	if e.cf.recs[www]["proxied"] != true {
		t.Fatal("proxy lost")
	}
	e.settled()

	// Led elsewhere: respected, by later syncs and "Sincronizează DNS" too.
	e.cf.put(www, "CNAME", "www.ex.ro", "ex.pages.dev")
	e.sync()
	e.post("/sites/1/dns", url.Values{"cf_proxied": {"1"}})
	e.want("CNAME", "www.ex.ro", "ex.pages.dev")
	if z := e.zone(); !strings.Contains(z, "www.ex.ro.\t300\tIN\tCNAME\tex.pages.dev.") || strings.Contains(z, "www.ex.ro.\t3600\tIN\tA") {
		t.Fatalf("%s", z)
	}
	if id, _ := e.cf.find("A", "ex.ro"); e.cf.recs[id]["proxied"] != true {
		t.Fatal("proxy not turned on")
	}
	e.settled()
	// Restored from the panel.
	if _, body := e.get("/sites/1"); !strings.Contains(body, `value="auto:addr www.ex.ro"`) {
		t.Fatal("not offered")
	}
	e.post("/sites/1/dns/restore", url.Values{"key": {"auto:addr www.ex.ro"}})
	e.want("A", "www.ex.ro", "203.0.113.8")
	e.want("CNAME", "www.ex.ro", "")
	e.settled()

	// Deleted there: not made again.
	www, _ = e.cf.find("A", "www.ex.ro")
	e.cf.del(www)
	e.sync()
	e.settled()
	e.want("A", "www.ex.ro", "")
	if strings.Contains(e.zone(), "www.ex.ro") {
		t.Fatalf("%s", e.zone())
	}

	// Mail: another MX and SPF stay, the rest is published; off removes it
	// and leaves a text added in the panel.
	e.cf.put("", "MX", "ex.ro", "mx.alt.ro", "priority", 5)
	e.post("/sites/1/dns/records", url.Values{"name": {"@"}, "type": {"TXT"}, "content": {"verificare=1"}})
	e.post("/sites/1/mail/enable", url.Values{})
	e.sync()
	e.want("MX", "ex.ro", "mx.alt.ro")
	e.want("A", "mail.ex.ro", "203.0.113.8")
	if id, _ := e.cf.find("A", "mail.ex.ro"); e.cf.recs[id]["proxied"] == true {
		t.Fatal("mail host behind the proxy")
	}
	if _, c := e.cf.find("TXT", "_dmarc.ex.ro"); !strings.Contains(c, "DMARC1") {
		t.Fatalf("DMARC %q", c)
	}
	e.settled()
	e.post("/sites/1/mail/disable", url.Values{})
	e.want("TXT", "_dmarc.ex.ro", "")
	e.want("A", "mail.ex.ro", "")
	e.want("TXT", "ex.ro", `"verificare=1"`)
	e.settled()

	// Without a public address nothing is touched.
	e.srv.Sites.DefaultIP = ""
	e.srv.Store.SetSetting(sites.SettingPublicIP, "")
	if _, err := e.srv.Sites.SyncAllCF(t.Context(), false); err == nil {
		t.Fatal("synced without an address")
	}
	e.want("A", "ex.ro", "203.0.113.8")
}

// Every record can be edited, also the ones the panel makes.
func TestCFEditAutomatic(t *testing.T) {
	e := newCFEnv(t)
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	e.post("/sites/1/mail/enable", url.Values{})
	e.post("/sites/subdomain", url.Values{"name": {"blog"}, "parent": {"ex.ro"}})
	e.sync()
	e.settled()
	edit := func(key string, v url.Values) string {
		t.Helper()
		v.Set("key", key)
		_, body := e.post("/sites/1/dns/auto", v)
		return body
	}
	released := func() string { return strings.Join(e.srv.Sites.ReleasedRecords(&store.Site{ID: 1}), ",") }

	// Each row has its edit link, and the form has what the record has.
	_, body := e.get("/sites/1")
	autos := e.srv.Sites.AutoDNSRecords(mustSite(e, 1))
	if len(autos) < 7 {
		t.Fatalf("%+v", autos)
	}
	for _, a := range autos {
		if n := strings.Count(body, "Modifică "+a.Type+" "+a.Name+`"`); n < 1 {
			t.Fatalf("no edit for %s", a.Key)
		}
		if _, form := e.get("/sites/1?edit=" + url.QueryEscape(a.Key)); !strings.Contains(form, `action="/sites/1/dns/auto"`) || !strings.Contains(form, `value="`+a.Key+`"`) || !strings.Contains(form, `value="`+a.Name+`"`) {
			t.Fatalf("form of %s", a.Key)
		}
	}

	// Only TTL and proxy: still the panel's, and shown as it is there.
	www := "auto:addr www.ex.ro"
	cid, _ := e.cf.find("A", "www.ex.ro")
	edit(www, url.Values{"name": {"www.ex.ro"}, "type": {"A"}, "content": {"203.0.113.7"}, "ttl": {"600"}})
	if fmt.Sprint(e.cf.recs[cid]["ttl"]) != "600" || released() != "" {
		t.Fatalf("%v %s", e.cf.recs[cid], released())
	}
	if _, form := e.get("/sites/1?edit=" + url.QueryEscape(www)); !strings.Contains(form, `value="600"`) {
		t.Fatal("TTL not shown")
	}
	edit(www, url.Values{"name": {"www"}, "type": {"A"}, "content": {"203.0.113.7"}, "proxied": {"1"}})
	if e.cf.recs[cid]["proxied"] != true || released() != "" {
		t.Fatalf("%v", e.cf.recs[cid])
	}
	e.settled()

	// Another value: changed in place at once, in BIND too, and now the user's.
	e.post("/sites/1/dns/local", url.Values{"on": {"1"}})
	if body := edit(www, url.Values{"name": {"www"}, "type": {"A"}, "content": {"198.51.100.9"}}); !strings.Contains(body, "modificată") {
		t.Fatal("edit A")
	}
	e.want("A", "www.ex.ro", "198.51.100.9")
	if now, _ := e.cf.find("A", "www.ex.ro"); now != cid || e.cf.recs[cid]["comment"] != cloudflare.UserMarker || released() != www {
		t.Fatalf("%v %s", e.cf.recs[cid], released())
	}
	if z := e.zone(); !strings.Contains(z, "www.ex.ro.\t300\tIN\tA\t198.51.100.9") || strings.Contains(z, "www.ex.ro.\t3600") {
		t.Fatalf("%s", z)
	}
	e.settled()
	if body := edit(www, url.Values{"name": {"www"}, "type": {"A"}, "content": {"198.51.100.1"}}); !strings.Contains(body, "nu mai e automată") {
		t.Fatal("edited twice from an old page")
	}

	// Mail records.
	edit("auto:mx ex.ro", url.Values{"name": {"ex.ro"}, "type": {"MX"}, "content": {"mx.alt.ro"}, "priority": {"5"}})
	edit("auto:spf ex.ro", url.Values{"name": {"ex.ro"}, "type": {"TXT"}, "content": {"v=spf1 mx include:alt.ro -all"}})
	edit("auto:dmarc _dmarc.ex.ro", url.Values{"name": {"_dmarc"}, "type": {"TXT"}, "content": {"v=DMARC1; p=none"}})
	e.want("MX", "ex.ro", "mx.alt.ro")
	e.want("TXT", "_dmarc.ex.ro", `"v=DMARC1; p=none"`)
	if !strings.Contains(e.zone(), "MX\t5 mx.alt.ro.") || strings.Count(e.zone(), "v=spf1") != 1 {
		t.Fatalf("%s", e.zone())
	}
	e.settled()
	if body := edit("auto:addr mail.ex.ro", url.Values{"name": {"mail"}, "type": {"A"}, "content": {"203.0.113.7"}, "proxied": {"1"}}); !strings.Contains(body, "nu poate trece prin proxy") {
		t.Fatal("mail behind the proxy")
	}

	// Another name and type.
	edit("auto:addr blog.ex.ro", url.Values{"name": {"posta"}, "type": {"CNAME"}, "content": {"alt.ro"}})
	e.want("A", "blog.ex.ro", "")
	e.want("CNAME", "posta.ex.ro", "alt.ro")
	e.settled()

	// Refused here: nothing changes, and the form keeps what was typed.
	apex := "auto:addr ex.ro"
	if body := edit(apex, url.Values{"name": {"@"}, "type": {"A"}, "content": {"nu-e-ip"}}); !strings.Contains(body, "adresă A invalidă") || !strings.Contains(body, ">nu-e-ip</textarea>") {
		t.Fatal("typed value lost")
	}
	if _, body := e.get("/sites/1?edit=" + url.QueryEscape(apex)); strings.Contains(body, "nu-e-ip") {
		t.Fatal("draft in a fresh form")
	}
	// Refused by Cloudflare: undone on both sides.
	before := released()
	if body := edit(apex, url.Values{"name": {"@"}, "type": {"A"}, "content": {"255.255.255.255"}}); !strings.Contains(body, "Content for A record") {
		t.Fatal("refusal not shown")
	}
	if id, _ := e.rec("A", "ex.ro"); id != 0 || released() != before {
		t.Fatalf("not undone: %s", released())
	}
	e.want("A", "ex.ro", "203.0.113.7")
	e.settled()

	// Back to automatic.
	for _, key := range strings.Split(released(), ",") {
		e.post("/sites/1/dns/restore", url.Values{"key": {key}})
	}
	if released() != "" {
		t.Fatal(released())
	}
	e.want("A", "www.ex.ro", "203.0.113.7")
	e.want("MX", "ex.ro", "mail.ex.ro")
	e.want("A", "blog.ex.ro", "203.0.113.7")
	e.settled()
}

func TestCFSyncTrouble(t *testing.T) {
	e := newCFEnv(t)
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	add := func(name, ip string) string {
		_, body := e.post("/sites/1/dns/records", url.Values{"name": {name}, "type": {"A"}, "content": {ip}})
		return body
	}
	// Refused by Cloudflare: undone here.
	if body := add("rau", "255.255.255.255"); !strings.Contains(body, "is invalid") {
		t.Fatal("not reported")
	}
	if id, _ := e.rec("A", "rau.ex.ro"); id != 0 {
		t.Fatal("kept")
	}
	// Cloudflare down: kept here and sent later; nothing lost.
	add("a", "192.0.2.1")
	add("b", "192.0.2.1")
	e.cf.down = true
	if body := add("c", "192.0.2.1"); !strings.Contains(body, "se reîncearcă") {
		t.Fatal("not reported")
	}
	idA, _ := e.rec("A", "a.ex.ro")
	idB, _ := e.rec("A", "b.ex.ro")
	e.post(fmt.Sprintf("/sites/1/dns/records/%d/delete", idA), url.Values{})
	e.post(fmt.Sprintf("/sites/1/dns/records/%d", idB), url.Values{"name": {"b"}, "type": {"A"}, "content": {"192.0.2.9"}})
	if _, body := e.get("/sites/1"); !strings.Contains(body, "badge err") {
		t.Fatal("error not shown")
	}
	e.cf.down = false
	e.sync()
	e.want("A", "a.ex.ro", "")
	e.want("A", "b.ex.ro", "192.0.2.9")
	e.want("A", "c.ex.ro", "192.0.2.1")

	// Changed on both sides: the newer one wins.
	both := func(older time.Duration, want string) {
		e.cf.down = true
		e.post(fmt.Sprintf("/sites/1/dns/records/%d", idB), url.Values{"name": {"b"}, "type": {"A"}, "content": {"192.0.2.20"}})
		e.cf.down = false
		cid, _ := e.cf.find("A", "b.ex.ro")
		// The record's local change is what moves in time here.
		list, _ := e.srv.Store.DNSRecords(1)
		for _, r := range list {
			if r.ID == idB {
				r.UpdatedAt = e.cf.clock.Add(older).Unix()
				e.srv.Store.UpdateDNSRecord(&r)
			}
		}
		e.cf.put(cid, "A", "b.ex.ro", "192.0.2.30")
		e.sync()
		e.want("A", "b.ex.ro", want)
		if _, c := e.rec("A", "b.ex.ro"); c != want {
			t.Fatalf("panel %s, want %s", c, want)
		}
		e.settled()
	}
	both(-time.Hour, "192.0.2.30")
	both(time.Hour, "192.0.2.20")

	// Another site takes a subdomain: its records are its own.
	e.cf.put("", "TXT", "x.shop.ex.ro", "unu")
	e.sync()
	e.post("/sites", url.Values{"domain": {"shop.ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	e.sync()
	if id, _ := e.rec("TXT", "x.shop.ex.ro"); id != 0 {
		t.Fatal("still with the first site")
	}
	if list, _ := e.srv.Store.DNSRecords(2); len(list) != 1 {
		t.Fatalf("%+v", list)
	}
	e.want("TXT", "x.shop.ex.ro", "unu")
	if _, body := e.post("/sites/1/dns/records", url.Values{"name": {"y.shop"}, "type": {"A"}, "content": {"192.0.2.1"}}); !strings.Contains(body, "ține de site-ul shop.ex.ro") {
		t.Fatal("record of another site")
	}
	// A subdomain over somebody's record is refused.
	if _, body := e.post("/sites/subdomain", url.Values{"name": {"c"}, "parent": {"ex.ro"}}); !strings.Contains(body, "are deja o înregistrare A") {
		t.Fatal("subdomain over a record")
	}
	// A subdomain's record lives and goes with it.
	e.post("/sites/subdomain", url.Values{"name": {"nou"}, "parent": {"ex.ro"}})
	e.want("A", "nou.ex.ro", "203.0.113.7")
	e.settled()
	e.post("/sites/1/hosts/1/delete", url.Values{})
	e.want("A", "nou.ex.ro", "")
	e.settled()
	if rel := e.srv.Sites.ReleasedRecords(mustSite(e, 1)); len(rel) != 0 {
		t.Fatalf("released: %v", rel)
	}
}

// "Sincronizează tot" connects local sites, without overwriting anything.
func TestCFSyncAllLinks(t *testing.T) {
	e := newCFEnv(t)
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"altundeva.ro"}, "kind": {"php"}})
	e.post("/sites/1/dns/local", url.Values{"on": {"1"}})
	e.post("/sites/1/dns/records", url.Values{"name": {"local"}, "type": {"A"}, "content": {"192.0.2.5"}})
	e.post("/sites/1/dns/records", url.Values{"name": {"dublu"}, "type": {"CNAME"}, "content": {"aici.ro"}})
	e.cf.put("", "A", "ex.ro", "198.51.100.77")
	e.cf.put("", "CNAME", "dublu.ex.ro", "acolo.ro")

	if _, body := e.get("/sites"); !strings.Contains(body, "Sincronizează tot DNS-ul") {
		t.Fatal("no button")
	}
	if _, body := e.post("/dns/sync", url.Values{}); !strings.Contains(body, "1 site-uri verificate") {
		t.Fatalf("%s", body)
	}
	e.want("A", "ex.ro", "198.51.100.77")
	e.want("A", "www.ex.ro", "203.0.113.7")
	e.want("A", "local.ex.ro", "192.0.2.5")
	e.want("CNAME", "dublu.ex.ro", "acolo.ro")
	if !strings.Contains(e.zone(), "ex.ro.\t300\tIN\tA\t198.51.100.77") || !strings.Contains(e.zone(), "CNAME\tacolo.ro.") {
		t.Fatalf("%s", e.zone())
	}
	if mustSite(e, 1).CFZone != "z1" || mustSite(e, 2).CFZone != "" {
		t.Fatal("zones")
	}
	e.settled()

	// The token goes: nothing is deleted anywhere.
	n, _ := e.srv.Store.DNSRecords(1)
	e.post("/settings", url.Values{"section": {"cloudflare"}, "remove": {"1"}})
	if _, err := e.srv.Sites.SyncAllCF(t.Context(), false); err == nil {
		t.Fatal("synced without a token")
	}
	if now, _ := e.srv.Store.DNSRecords(1); len(now) != len(n) {
		t.Fatal("records lost")
	}
}

func mustSite(e *cfEnv, id int64) *store.Site {
	s, err := e.srv.Store.Site(id)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// MX and SPF name mail.<domain>, also for a domain published with the
// server's name before, and the server when mail.<domain> isn't the panel's.
func TestMailRecordsNames(t *testing.T) {
	e := newCFEnv(t)
	e.post("/sites", url.Values{"domain": {"ex.ro"}, "kind": {"php"}, "cloudflare": {"1"}})
	want := func(host string) {
		t.Helper()
		e.want("MX", "ex.ro", host)
		if _, c := e.cf.find("TXT", "ex.ro"); !strings.Contains(c, "v=spf1 mx a:"+host+" ") {
			t.Fatalf("SPF %q", c)
		}
		e.settled()
	}
	// Somebody else's mail.ex.ro stays, and mail isn't sent there.
	e.cf.put("", "A", "mail.ex.ro", "192.0.2.9")
	e.post("/sites/1/mail/enable", url.Values{})
	want("panel.host.ro")
	e.want("A", "mail.ex.ro", "192.0.2.9")

	// Given back to the panel: the published records follow.
	if err := e.srv.Sites.RestoreAutoDNS(t.Context(), 1, "auto:addr mail.ex.ro"); err != nil {
		t.Fatal(err)
	}
	e.want("A", "mail.ex.ro", "203.0.113.7")
	want("mail.ex.ro")

	// Changed there: back to the server's name in the same sync.
	id, _ := e.cf.find("A", "mail.ex.ro")
	e.cf.put(id, "A", "mail.ex.ro", "192.0.2.9")
	e.sync()
	want("panel.host.ro")
}
