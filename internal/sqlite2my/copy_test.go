package sqlite2my

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

const sample = `
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email VARCHAR(190) NOT NULL UNIQUE, name varchar NOT NULL DEFAULT 'O''Ana', bio TEXT,
  active BOOLEAN NOT NULL DEFAULT 1, created_at DATETIME, born DATE, score NUMERIC(8,2), ratio REAL, pic BLOB, big INTEGER, "order" TEXT DEFAULT '', odd INTEGER);
INSERT INTO users VALUES (1,'a@x.ro','Ana','ăîșț 😀 ''q'' \n',1,'2024-01-02 03:04:05.123456','2000-02-29',12.34,0.1,x'00ff27',9007199254740993,'1',5),
 (7,'b@x.ro','Bob',NULL,0,'2024-01-02T03:04:05+02:00',NULL,NULL,1e300,NULL,-5,'','text');
CREATE TABLE votes (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, poll TEXT NOT NULL, at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id, poll));
CREATE INDEX votes_poll ON votes(poll);
CREATE INDEX votes_part ON votes(poll) WHERE user_id > 3;
INSERT INTO votes VALUES (1,'p1','2024-05-05 10:00:00'),(7,'p1','not a date');
CREATE TABLE migrations (id INTEGER PRIMARY KEY, migration TEXT);
INSERT INTO migrations VALUES (1,'old');
CREATE TABLE empty_one (k TEXT, v JSON);
CREATE VIEW v AS SELECT 1;
CREATE TRIGGER tr AFTER INSERT ON votes BEGIN SELECT 1; END;
`

func liteFile(t *testing.T, text string) *sql.DB {
	p := filepath.Join(t.TempDir(), "a b?%.sqlite")
	f, err := sql.Open("sqlite", "file:"+strings.NewReplacer("%", "%25", "?", "%3f", " ", "%20").Replace(p))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Exec(text); err != nil {
		t.Fatal(err)
	}
	f.Close()
	db, err := Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestTypes(t *testing.T) {
	ctx := context.Background()
	tabs, notes, err := read(ctx, liteFile(t, sample))
	if err != nil || len(tabs) != 4 {
		t.Fatal(tabs, err)
	}
	if s := strings.Join(notes, "|"); !strings.Contains(s, "1 view") || !strings.Contains(s, "1 triggere") || !strings.Contains(s, "votes_part") {
		t.Fatal(s)
	}
	src := liteFile(t, sample)
	want := map[string]string{"id": "BIGINT", "email": "VARCHAR(190)", "name": "VARCHAR(255)", "bio": "LONGTEXT", "active": "TINYINT(1)", "created_at": "DATETIME(6)",
		"born": "DATE", "score": "DECIMAL(8,2)", "ratio": "DOUBLE", "pic": "LONGBLOB", "big": "BIGINT", "order": "LONGTEXT", "odd": "LONGTEXT"}
	if err := chooseTypes(ctx, src, tabs[0]); err != nil {
		t.Fatal(err)
	}
	for _, c := range tabs[0].cols {
		if c.typ != want[c.name] {
			t.Errorf("%s: %s, want %s", c.name, c.typ, want[c.name])
		}
	}
	if err := chooseTypes(ctx, src, tabs[1]); err != nil || tabs[1].cols[1].typ != "VARCHAR(255)" || tabs[1].cols[2].typ != "LONGTEXT" {
		t.Error(err, tabs[1].cols[1], tabs[1].cols[2])
	}
}

func TestOpenDamaged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte(Magic+strings.Repeat("x", 5000)), 0o600)
	if _, err := Open(context.Background(), p); err == nil {
		t.Fatal("opened")
	}
}

// Needs a real MariaDB: HPANEL_TEST_MARIADB_DSN, an account that may create
// databases.
func TestCopyReal(t *testing.T) {
	dsn := os.Getenv("HPANEL_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("HPANEL_TEST_MARIADB_DSN")
	}
	ctx := context.Background()
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName, cfg.InterpolateParams = "", true
	root, _ := sql.Open("mysql", cfg.FormatDSN())
	defer root.Close()
	exec := func(db *sql.DB, q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	exec(root, "DROP DATABASE IF EXISTS hpt_lite")
	exec(root, "CREATE DATABASE hpt_lite CHARACTER SET utf8mb4")
	defer root.Exec("DROP DATABASE hpt_lite")
	cfg.DBName = "hpt_lite"
	dst, _ := sql.Open("mysql", cfg.FormatDSN())
	defer dst.Close()
	get := func(q string) string {
		t.Helper()
		var s sql.NullString
		if err := dst.QueryRow(q).Scan(&s); err != nil {
			t.Fatal(q, err)
		}
		return s.String
	}
	src := liteFile(t, sample)
	res, err := Copy(ctx, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(res)
	if res.Rows != 5 || res.Tables != 4 || len(res.Created) != 4 {
		t.Fatalf("%+v", res)
	}
	for q, w := range map[string]string{
		"SELECT CONCAT(name,'|',bio,'|',created_at,'|',score,'|',ratio,'|',HEX(pic),'|',big,'|',odd) FROM users WHERE id=1":                                  "Ana|ăîșț 😀 'q' \\n|2024-01-02 03:04:05.123456|12.34|0.1|00FF27|9007199254740993|5",
		"SELECT CONCAT(created_at,'|',ratio,'|',odd) FROM users WHERE id=7":                                                                                  "2024-01-02 01:04:05.000000|1e300|text",
		"SELECT at FROM votes WHERE user_id=7":                                                                                                               "not a date",
		"SELECT COUNT(*) FROM information_schema.key_column_usage WHERE table_schema='hpt_lite' AND referenced_table_name='users'":                           "1",
		"SELECT COUNT(DISTINCT table_name, index_name) FROM information_schema.statistics WHERE table_schema='hpt_lite' AND table_name IN ('users','votes')": "4",
	} {
		if g := get(q); g != w {
			t.Errorf("%s\n got %q\nwant %q", q, g, w)
		}
	}
	exec(dst, "INSERT INTO users (email) VALUES ('c@x.ro')")
	if g := get("SELECT CONCAT(id,name,active) FROM users WHERE email='c@x.ro'"); g != "8O'Ana1" {
		t.Error("defaults:", g)
	}

	// Again, over the same tables: the rows are replaced, migrations stay.
	exec(dst, "UPDATE migrations SET migration='new'")
	exec(dst, "ALTER TABLE users ADD extra INT")
	if res, err = Copy(ctx, src, dst); err != nil || len(res.Created) != 0 {
		t.Fatal(res, err)
	}
	if g := get("SELECT CONCAT((SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM votes),(SELECT migration FROM migrations))"); g != "22new" {
		t.Error("again:", g)
	}
}

// A failure leaves the database as it was.
func TestCopyFailureReal(t *testing.T) {
	dsn := os.Getenv("HPANEL_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("HPANEL_TEST_MARIADB_DSN")
	}
	cfg, _ := mysql.ParseDSN(dsn)
	cfg.DBName, cfg.InterpolateParams = "", true
	root, _ := sql.Open("mysql", cfg.FormatDSN())
	defer root.Close()
	root.Exec("DROP DATABASE IF EXISTS hpt_lite2")
	if _, err := root.Exec("CREATE DATABASE hpt_lite2"); err != nil {
		t.Fatal(err)
	}
	defer root.Exec("DROP DATABASE hpt_lite2")
	cfg.DBName = "hpt_lite2"
	dst, _ := sql.Open("mysql", cfg.FormatDSN())
	defer dst.Close()
	if _, err := dst.Exec("CREATE TABLE b (x VARCHAR(2) NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	dst.Exec("INSERT INTO b VALUES ('ok')")
	for _, text := range []string{
		"CREATE TABLE a (x INT); INSERT INTO a VALUES (1); CREATE TABLE b (x TEXT); INSERT INTO b VALUES ('too long')",
		"CREATE TABLE a (x INT); INSERT INTO a VALUES (1); CREATE TABLE b (y TEXT); INSERT INTO b VALUES ('no')",
	} {
		_, err := Copy(context.Background(), liteFile(t, text), dst)
		if err == nil || !strings.Contains(err.Error(), "tabelul b") {
			t.Fatal(err)
		}
		var tabs, v string
		dst.QueryRow("SELECT GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema='hpt_lite2'").Scan(&tabs)
		dst.QueryRow("SELECT GROUP_CONCAT(x) FROM b").Scan(&v)
		if tabs != "b" || v != "ok" {
			t.Fatalf("after %v: %s %s", err, tabs, v)
		}
	}
}

// PHP stores binary data as text, whatever the column's type says: a PDF
// with a UTF-16 title came back as "Incorrect string value".
func TestBinaryAsTextReal(t *testing.T) {
	const pdf = "255044462d312e370a2854297e00feff0064006f0063ff270a25454f46"
	src := liteFile(t, `CREATE TABLE votes (id INTEGER PRIMARY KEY, receipt_pdf blob, loose TEXT, note blob, hash blob NOT NULL UNIQUE);
		CREATE TABLE props (a varchar, b varchar, c varchar, d varchar, UNIQUE (a, b, c, d)); INSERT INTO props VALUES ('x', 'y', 'z', '1');
		INSERT INTO votes VALUES (1, CAST(x'`+pdf+`' AS TEXT), CAST(x'`+pdf+`' AS TEXT), 'plain', CAST(x'ff00fe' AS TEXT)), (2, NULL, 'ok', NULL, CAST(x'ff01' AS TEXT))`)
	ctx := context.Background()
	tabs, _, err := read(ctx, src)
	if err == nil {
		err = chooseTypes(ctx, src, tabs[0])
	}
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"BIGINT", "LONGBLOB", "LONGBLOB", "LONGBLOB", "VARBINARY(255)"} {
		if c := tabs[0].cols[i]; c.typ != want {
			t.Errorf("%s: %s, want %s", c.name, c.typ, want)
		}
	}

	dsn := os.Getenv("HPANEL_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("HPANEL_TEST_MARIADB_DSN")
	}
	cfg, _ := mysql.ParseDSN(dsn)
	cfg.DBName, cfg.InterpolateParams = "", true
	root, _ := sql.Open("mysql", cfg.FormatDSN())
	defer root.Close()
	root.Exec("DROP DATABASE IF EXISTS hpt_lite3")
	if _, err := root.Exec("CREATE DATABASE hpt_lite3 CHARACTER SET utf8mb4"); err != nil {
		t.Fatal(err)
	}
	defer root.Exec("DROP DATABASE hpt_lite3")
	cfg.DBName = "hpt_lite3"
	dst, _ := sql.Open("mysql", cfg.FormatDSN())
	defer dst.Close()
	for _, when := range []string{"new table", "over the old rows"} {
		res, err := Copy(ctx, src, dst)
		if err != nil || len(res.Notes) != 0 {
			t.Fatal(when, err, res.Notes)
		}
		var a, b, h string
		if err := dst.QueryRow("SELECT LOWER(HEX(receipt_pdf)), LOWER(HEX(loose)), LOWER(HEX(hash)) FROM votes WHERE id=1").Scan(&a, &b, &h); err != nil || a != pdf || b != pdf || h != "ff00fe" {
			t.Fatal(when, err, a, b, h)
		}
		// A unique key over 3072 bytes still refuses the same row twice.
		if _, err := dst.Exec("INSERT INTO props VALUES ('x', 'y', 'z', '1')"); err == nil || !strings.Contains(err.Error(), "Duplicate") {
			t.Fatal(when, err)
		}
	}
}
