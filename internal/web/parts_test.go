package web

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// inParts sends a form like static/upload.js does.
type inParts struct {
	e       *env
	url     string
	headers map[string]string
}

func (p inParts) send(q url.Values, body []byte) (int, string) {
	req, _ := http.NewRequest("POST", p.e.url+p.url+"?"+q.Encode(), bytes.NewReader(body))
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	resp, err := p.e.c.Do(req)
	if err != nil {
		p.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (p inParts) start(typ string, size int) string {
	code, id := p.send(url.Values{"size": {fmt.Sprint(size)}, "type": {typ}}, nil)
	if code != 200 {
		p.e.t.Fatalf("start: %d %s", code, id)
	}
	return id
}

func (p inParts) all(typ string, body []byte) string {
	id := p.start(typ, len(body))
	for off := 0; off < len(body); off += 1000 {
		part := body[off:min(off+1000, len(body))]
		for range 2 { // the answer of the first was lost
			if code, b := p.send(url.Values{"id": {id}, "off": {fmt.Sprint(off)}}, part); code != 204 {
				p.e.t.Fatalf("part %d: %d %s", off, code, b)
			}
		}
	}
	return id
}

func form(csrf, file, content string, kv ...string) (string, []byte) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	w.WriteField("csrf", csrf)
	for i := 0; i < len(kv); i += 2 {
		w.WriteField(kv[i], kv[i+1])
	}
	f, _ := w.CreateFormFile("file", file)
	io.WriteString(f, content)
	w.Close()
	return w.FormDataContentType(), b.Bytes()
}

func TestUploadInParts(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"mare.ro"}, "kind": {"php"}})
	e.get("/sites/1/files?p=public_html")
	content := strings.Repeat("0123456789", 1234)
	typ, body := form(e.csrf, "mare.bin", content, "dir", "public_html")
	p := inParts{e, partsURL, map[string]string{"X-CSRF": e.csrf}}

	id := p.all(typ, body)
	if _, b := e.post("/sites/1/files/upload?hp_body="+id, url.Values{}); !strings.Contains(b, "1 fișier(e) încărcate") {
		t.Fatalf("upload: %s", b)
	}
	got, err := os.ReadFile(filepath.Join(e.root, "mare.ro", "public_html", "mare.bin"))
	if err != nil || string(got) != content {
		t.Fatalf("file: %d bytes, %v", len(got), err)
	}
	// Used once, and nothing is left.
	if code, _ := e.post("/sites/1/files/upload?hp_body="+id, url.Values{}); code != 400 {
		t.Fatalf("second use: %d", code)
	}
	for _, d := range []string{e.srv.UploadDir, filepath.Join(e.root, "mare.ro", "tmp", ".uploads")} {
		if l, _ := os.ReadDir(d); len(l) != 0 {
			t.Fatalf("left in %s: %v", d, l)
		}
	}

	// The form's own token still counts, and so does the one of the parts.
	typ, bad := form("forged", "x.bin", content, "dir", "public_html")
	if code, _ := e.post("/sites/1/files/upload?hp_body="+p.all(typ, bad), url.Values{}); code != 403 {
		t.Fatalf("forged form: %d", code)
	}
	if code, _ := (inParts{e, partsURL, nil}).send(url.Values{"size": {"10"}, "type": {typ}}, nil); code != 403 {
		t.Fatalf("no token: %d", code)
	}

	// Unfinished, out of order, too large, not a form.
	id = p.start(typ, len(body))
	if code, _ := p.send(url.Values{"id": {id}, "off": {"500"}}, body[:10]); code != 409 {
		t.Fatalf("gap: %d", code)
	}
	if code, _ := p.send(url.Values{"id": {id}, "off": {"0"}}, append(body, body...)); code != 409 {
		t.Fatalf("more than announced: %d", code)
	}
	if code, _ := e.post("/sites/1/files/upload?hp_body="+id, url.Values{}); code != 400 {
		t.Fatalf("unfinished: %d", code)
	}
	if code, b := p.send(url.Values{"size": {fmt.Sprint(maxBody + 1)}, "type": {typ}}, nil); code != 422 || !strings.Contains(b, "2048 MB") {
		t.Fatalf("too large: %d %s", code, b)
	}
	if code, _ := p.send(url.Values{"size": {"10"}, "type": {"text/plain"}}, nil); code != 422 {
		t.Fatalf("type: %d", code)
	}

	// Another session can't touch it.
	o := e.as()
	o.get("/login")
	o.login()
	op := inParts{o, partsURL, map[string]string{"X-CSRF": o.csrf}}
	if code, _ := op.send(url.Values{"id": {id}, "off": {"0"}}, body[:10]); code != 409 {
		t.Fatalf("other session: %d", code)
	}

	// At most three unfinished per session; the rest expire.
	for range 5 {
		p.start(typ, 10)
	}
	if l, _ := os.ReadDir(e.srv.UploadDir); len(l) != partsPer {
		t.Fatalf("unfinished: %d", len(l))
	}
	e.srv.parts.expire(time.Now().Add(2 * partsIdle))
	if l, _ := os.ReadDir(e.srv.UploadDir); len(l) != 0 {
		t.Fatalf("not expired: %d", len(l))
	}
}

func TestImportSQLUpload(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.post("/sites", url.Values{"domain": {"sql.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"wp"}})
	_, page := e.get("/sites/1")
	if !strings.Contains(page, `data-open="db-import" data-id="1"`) {
		t.Fatal("no import button")
	}
	p := inParts{e, partsURL, map[string]string{"X-CSRF": e.csrf}}
	sql := "SELECT 1;" + strings.Repeat("-- x\n", 2000)
	typ, body := form(e.csrf, "dump.sql", sql, "db", "1", "from", "db", "path", "")
	if _, b := e.post("/sites/1/backups/import?hp_body="+p.all(typ, body), url.Values{}); !strings.Contains(b, "Fișierul SQL a fost importat") {
		t.Fatalf("import: %s", b)
	}
	if n := len(e.dumps.imported); n != 1 || !strings.HasSuffix(e.dumps.imported[0], ":"+sql) {
		t.Fatalf("imported: %d", n)
	}
	if l, _ := os.ReadDir(filepath.Join(e.root, "sql.ro", "tmp", ".uploads")); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
	typ, body = form(e.csrf, "dump.zip", "x", "db", "1")
	if _, b := e.post("/sites/1/backups/import?hp_body="+p.all(typ, body), url.Values{}); !strings.Contains(b, "alege un fișier .sql") {
		t.Fatal("zip accepted")
	}
}

func TestDBAdminParts(t *testing.T) {
	e := newEnv(t)
	e.srv.Sites.DB = &fakeToolDB{}
	var query, typ, body string
	pma := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		query, typ, body = r.URL.RawQuery, r.Header.Get("Content-Type"), string(b)
	}))
	defer pma.Close()
	e.srv.DBAdmin = &DBAdmin{PMAAddr: strings.TrimPrefix(pma.URL, "http://"), PMASecret: "s"}
	e.login()
	e.post("/sites", url.Values{"domain": {"pma.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"wp"}})
	if code, b := e.get("/dbadmin/1/hpanel-upload.js"); code != 200 || !strings.Contains(b, "hp_body") {
		t.Fatalf("script: %d", code)
	}
	ct, data := form("x", "dump.sql", strings.Repeat("SELECT 1;\n", 500))
	p := inParts{e, "/dbadmin/1" + toolPartsPath, map[string]string{"X-HPanel-Parts": "1"}}
	id := p.all(ct, data)
	// Not for the panel, which has its own.
	if code, _ := e.post("/sites/1/backups/import?hp_body="+id, url.Values{}); code != 400 {
		t.Fatalf("used in the panel: %d", code)
	}
	if code, b := e.post("/dbadmin/1/index.php?route=%2Fimport&hp_body="+id, url.Values{}); code != 200 {
		t.Fatalf("import: %d %s", code, b)
	}
	if query != "route=%2Fimport" || typ != ct || body != string(data) {
		t.Fatalf("phpMyAdmin got %q %q, %d bytes", query, typ, len(body))
	}
	if code, _ := (inParts{e, p.url, nil}).send(url.Values{"size": {"10"}, "type": {ct}}, nil); code != 403 {
		t.Fatalf("without the header: %d", code)
	}
	if code, _ := (inParts{e.as(), p.url, p.headers}).send(url.Values{"size": {"10"}, "type": {ct}}, nil); code != 401 {
		t.Fatalf("without a login: %d", code)
	}
}
