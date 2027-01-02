package web

import (
	"compress/gzip"
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/vadikonline1/shared-hosting/internal/sqlite2my"
)

// liteDumper is a fakeDumper that reads SQLite files like MariaDB's.
type liteDumper struct {
	fakeDumper
	rows int
	old  string
}

func (f *liteDumper) Dump(_ context.Context, _, path string) error {
	return os.WriteFile(path, []byte(f.old), 0o600)
}

func (f *liteDumper) ImportSQLite(ctx context.Context, db, _, path string) (r sqlite2my.Result, err error) {
	s, err := sqlite2my.Open(ctx, path)
	if err != nil {
		return r, err
	}
	defer s.Close()
	f.imported = append(f.imported, db)
	return sqlite2my.Result{Tables: 1, Rows: 3}, s.QueryRow("SELECT COUNT(*) FROM t").Scan(&f.rows)
}

func TestImportFoundFiles(t *testing.T) {
	e := newEnv(t)
	d := &liteDumper{old: "-- header\n"}
	e.srv.Sites.Backups.Dumper = d
	e.login()
	e.post("/sites", url.Values{"domain": {"vot.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"wp"}})
	root := filepath.Join(e.root, "vot.ro")
	put := func(p, c string) {
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0o775)
		if err := os.WriteFile(p, []byte(c), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	_, page := e.get("/sites/1")
	if !strings.Contains(page, "niciun fișier SQL sau SQLite") {
		t.Fatal("found something in an empty site")
	}
	lite := filepath.Join(t.TempDir(), "a.sqlite")
	s, _ := sql.Open("sqlite", lite)
	if _, err := s.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1),(2),(3)"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	b, _ := os.ReadFile(lite)
	put("tmp/vechi/dump.sql", "SELECT 1;")
	put("tmp/voting.db", string(b))
	put("tmp/Thumbs.db", "not a database")
	put("tmp/copiere-1/x.sql", "SELECT 1;")
	for n, c := range map[string]string{"artisan": "x", "composer.json": `{"require":{"laravel/framework":"^12.0"}}`, "public/index.php": "x", "bootstrap/app.php": "x",
		"database/database.sqlite": string(b), "database/date.sql": "SELECT 2;", "storage/app/data/v.sqlite": string(b)} {
		put("public_html/vot.ro/"+n, c)
	}
	_, page = e.get("/sites/1")
	for _, p := range []string{"tmp/vechi/dump.sql", "tmp/voting.db", "public_html/vot.ro/database/database.sqlite", "public_html/vot.ro/database/date.sql", "public_html/vot.ro/storage/app/data/v.sqlite"} {
		if !strings.Contains(page, `<option value="`+p+`">`) {
			t.Errorf("not offered: %s", p)
		}
	}
	for _, p := range []string{"Thumbs.db", "copiere-1"} {
		if strings.Contains(page, p) {
			t.Errorf("offered: %s", p)
		}
	}

	imp := func(p string) string {
		_, b := e.post("/sites/1/backups/import", url.Values{"from": {"db"}, "db": {"1"}, "path": {p}})
		return b
	}
	if b := imp("public_html/vot.ro/database/database.sqlite"); !strings.Contains(b, "3 rânduri în 1 tabele") || d.rows != 3 {
		t.Fatalf("sqlite: %d %s", d.rows, b)
	}
	if l, _ := filepath.Glob(filepath.Join(root, "tmp", "inainte-*")); len(l) != 0 {
		t.Fatal("kept an empty database")
	}
	d.old = "-- header\nCREATE TABLE x (a INT);\n" + strings.Repeat("INSERT;\n", 100000)
	if b := imp("tmp/vechi/dump.sql"); !strings.Contains(b, "72 de ore în tmp/inainte-de-import-") {
		t.Fatal(b)
	}
	l, _ := filepath.Glob(filepath.Join(root, "tmp", "inainte-*.sql.gz"))
	if len(l) != 1 {
		t.Fatal(l)
	}
	f, _ := os.Open(l[0])
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(z); err != nil || string(got) != d.old {
		t.Fatal("old content differs", err)
	}
	if b := imp("../../etc/passwd"); !strings.Contains(b, "flash err") && !strings.Contains(b, "err") {
		t.Fatal(b)
	}
	if l, _ := os.ReadDir(e.srv.Sites.Backups.TmpDir); len(l) != 0 {
		t.Fatal("left in the panel's directory", l)
	}

	e.srv.Sites.Backups.Dumper = e.dumps
	if b := imp("tmp/voting.db"); !strings.Contains(b, "doar într-o bază MariaDB") {
		t.Fatal(b)
	}
}

// passDumper keeps the password an import connects with.
type passDumper struct {
	fakeDumper
	pass string
}

func (f *passDumper) Import(_ context.Context, _, pass string, _ io.Reader) error {
	f.pass = pass
	return nil
}

// An import uses the same account as phpMyAdmin: if it changed the password,
// phpMyAdmin would be locked out until the panel restarts.
func TestImportKeepsToolConnected(t *testing.T) {
	e := newEnv(t)
	my, d := &fakeToolDB{}, &passDumper{}
	e.srv.Sites.DB, e.srv.Sites.Backups.Dumper = my, d
	sent := ""
	pma := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { sent = r.Header.Get("X-HPanel-Pass") }))
	defer pma.Close()
	e.srv.DBAdmin = &DBAdmin{PMAAddr: strings.TrimPrefix(pma.URL, "http://"), PMASecret: "s"}
	e.login()
	e.post("/sites", url.Values{"domain": {"vot.ro"}, "kind": {"php"}})
	e.post("/sites/1/db", url.Values{"name": {"wp"}})
	if err := os.WriteFile(filepath.Join(e.root, "vot.ro", "tmp", "a.sql"), []byte("SELECT 1;"), 0o664); err != nil {
		t.Fatal(err)
	}
	works := func(when, path string) {
		t.Helper()
		if c, _ := e.get("/dbadmin/1" + path); c != 200 || sent == "" || sent != my.pass["vot_ro_wp"] {
			t.Fatalf("%s: %d, phpMyAdmin has %q, the account %q", when, c, sent, my.pass["vot_ro_wp"])
		}
	}
	works("first time", "/")
	e.post("/sites/1/backups/import", url.Values{"from": {"db"}, "db": {"1"}, "path": {"tmp/a.sql"}})
	if d.pass == "" || d.pass != my.pass["vot_ro_wp"] {
		t.Fatalf("import connected with %q", d.pass)
	}
	works("open tab after an import", "/index.php?route=/sql")

	// Changed from inside phpMyAdmin (SET PASSWORD): the button repairs it.
	my.pass["vot_ro_wp"] = "alta"
	works("opened again", "/")
}
