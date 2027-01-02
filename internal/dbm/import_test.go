package dbm

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These need real servers: HPANEL_TEST_MARIADB_DSN and
// HPANEL_TEST_POSTGRES_DSN name the panel's account on each.

func TestMariaDBImport(t *testing.T) {
	dsn := os.Getenv("HPANEL_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("HPANEL_TEST_MARIADB_DSN")
	}
	ctx := context.Background()
	m, err := Open(dsn, "%")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"hpt_a", "hpt_b"} {
		_ = m.Drop(ctx, n, n)
		if err := m.Create(ctx, n, n, "p"); err != nil {
			t.Fatal(err)
		}
		if err := m.EnsureTool(ctx, n, n, "unealta"); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Drop(ctx, n, n); _ = m.DropTool(ctx, n) }()
	}
	d := &Dumper{DSN: dsn}
	good := "CREATE TABLE t (id int primary key auto_increment, v longtext);\nINSERT INTO t (v) VALUES ('a;\\'b'),('ț');\n" +
		"CREATE VIEW w AS SELECT v FROM t;\nDELIMITER ;;\nCREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.v = CONCAT(NEW.v, '!'); END;;\nDELIMITER ;\n" +
		"CREATE FUNCTION f() RETURNS int DETERMINISTIC RETURN 7;"
	if err := d.Import(ctx, "hpt_a", "unealta", strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	// A dump of our own goes back in, over what is there and elsewhere.
	p := filepath.Join(t.TempDir(), "a.sql")
	if err := d.Dump(ctx, "hpt_a", p); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"hpt_a", "hpt_b"} {
		f, _ := os.Open(p)
		err := d.Import(ctx, n, "unealta", f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		// phpMyAdmin stays connected: the import did not touch its account.
		tool, _ := OpenAs(dsn, n, ToolUser(n), "unealta")
		if err := tool.Ping(); err != nil {
			t.Error(err)
		}
		tool.Close()
		// The site's own account can use what was imported.
		db, _ := OpenAs(dsn, n, n, "p")
		if _, err := db.Exec("INSERT INTO t (v) VALUES ('new')"); err != nil {
			t.Error(err)
		}
		var v sql.NullString
		var c int
		if err := db.QueryRow("SELECT group_concat(v), f() FROM w").Scan(&v, &c); err != nil || v.String != "a;'b,ț,new!" || c != 7 {
			t.Error(n, v.String, c, err)
		}
		db.Close()
	}
	out := filepath.Join(t.TempDir(), "pwned")
	for _, bad := range []string{
		"\\! touch " + out + "\n", "system touch " + out + ";", "source /etc/passwd\n",
		"DROP TABLE hpt_b.t;", "SELECT * FROM mysql.global_priv;", "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t;",
		"SELECT 1 INTO OUTFILE '/tmp/x';", "CREATE USER x;SELECT * FROM hpt_b.t;",
	} {
		if err := d.Import(ctx, "hpt_a", "unealta", strings.NewReader(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a command ran on the server")
	}
}

func TestPostgresImport(t *testing.T) {
	dsn := os.Getenv("HPANEL_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("HPANEL_TEST_POSTGRES_DSN")
	}
	ctx := context.Background()
	p, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"hpt_a", "hpt_b"} {
		_ = p.Drop(ctx, n, n)
		_ = p.DropTool(ctx, n)
		if err := p.Create(ctx, n, n, "p"); err != nil {
			t.Fatal(err)
		}
		if err := p.EnsureTool(ctx, n, n, "unealta"); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = p.Drop(ctx, n, n); _ = p.DropTool(ctx, n) }()
	}
	d := &PGDumper{DSN: dsn}
	good := `CREATE TABLE t (id serial primary key, v text);
COPY t (id, v) FROM stdin;
1	a;'b\\
2	ț \N
3	\N
\.
CREATE TABLE empty (a int);
COPY empty FROM stdin;
\.
SELECT setval('t_id_seq', 3);
CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN 7; END; $$;
CREATE FUNCTION g() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 8; END;`
	if err := d.Import(ctx, "hpt_a", "unealta", strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "a.sql")
	if err := d.Dump(ctx, "hpt_a", file); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(file)
	err = d.Import(ctx, "hpt_b", "unealta", f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", strings.Replace(strings.Replace(dsn, "hpanel:", "hpt_b:", 1), "/postgres", "/hpt_b", 1))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var owner, v string
	var sum int
	if err := db.QueryRow("SELECT tableowner FROM pg_tables WHERE tablename='t'").Scan(&owner); err != nil || owner != "hpt_b" {
		t.Error(owner, err)
	}
	if err := db.QueryRow("INSERT INTO t (v) VALUES ('x') RETURNING id+f()+g()").Scan(&sum); err != nil || sum != 19 {
		t.Error(sum, err)
	}
	if err := db.QueryRow("SELECT string_agg(v, '|' ORDER BY id) FROM t").Scan(&v); err != nil || v != `a;'b\|ț N|x` {
		t.Errorf("%q %v", v, err)
	}
	out := filepath.Join(t.TempDir(), "pwned")
	for _, bad := range []string{
		"\\! touch " + out + "\n", "SELECT 1 \\! touch " + out + "\n;", "COPY t TO PROGRAM 'touch " + out + "';",
		"RESET ROLE; CREATE ROLE evil;", "RESET ROLE; SET ROLE hpanel;", "SET ROLE hpt_b;", "CREATE DATABASE evil;",
		"COPY t (id, v) FROM stdin;\n9\tx\n",
	} {
		if err := d.Import(ctx, "hpt_a", "unealta", strings.NewReader(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a command ran on the server")
	}
}
