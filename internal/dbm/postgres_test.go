package dbm

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Needs a PostgreSQL server: HPANEL_TEST_PG=postgres://hpanel:pw@127.0.0.1:5432/postgres?sslmode=disable
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("HPANEL_TEST_PG")
	if dsn == "" {
		t.Skip("HPANEL_TEST_PG not set")
	}
	ctx := context.Background()
	p, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	p.Drop(ctx, "t_app", "t_app")
	if err := p.Create(ctx, "t_app", "t_app", "o'parola-1"); err != nil {
		t.Fatal(err)
	}
	defer p.Drop(ctx, "t_app", "t_app")
	if err := p.Create(ctx, "t_app", "t_app", "x"); err == nil {
		t.Fatal("duplicate created")
	}
	if err := p.Create(ctx, "bad;name", "x", "x"); err == nil {
		t.Fatal("bad name")
	}
	// The site role logs in and owns its database.
	site, err := sql.Open("pgx", strings.Replace(strings.Replace(dsn, "hpanel:", "t_app:", 1), "/postgres?", "/t_app?", 1))
	if err != nil {
		t.Fatal(err)
	}
	site.Close()
	u := strings.Split(strings.Split(dsn, "@")[1], "/")[0]
	site, _ = sql.Open("pgx", "postgres://t_app:"+"o%27parola-1@"+u+"/t_app?sslmode=disable")
	defer site.Close()
	if _, err := site.Exec("CREATE TABLE notes(id int primary key, txt text); INSERT INTO notes VALUES (1, 'salut')"); err != nil {
		t.Fatal(err)
	}
	// Another site's role can't connect (PUBLIC revoked).
	p.Drop(ctx, "t_b", "t_b")
	if err := p.Create(ctx, "t_b", "t_b", "parola-b-123"); err != nil {
		t.Fatal(err)
	}
	defer p.Drop(ctx, "t_b", "t_b")
	other, _ := sql.Open("pgx", "postgres://t_b:parola-b-123@"+u+"/t_app?sslmode=disable")
	if err := other.Ping(); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("t_b reached t_app: %v", err)
	}
	other.Close()

	d := &PGDumper{DSN: dsn}
	out := filepath.Join(t.TempDir(), "d.sql")
	if err := d.Dump(ctx, "t_app", out); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), "salut") || strings.Contains(string(b), "OWNER TO") {
		t.Fatal("dump content")
	}
	site.Exec("DROP TABLE notes")
	f, _ := os.Open(out)
	defer f.Close()
	if err := p.EnsureTool(ctx, "t_app", "t_app", "unealta"); err != nil {
		t.Fatal(err)
	}
	defer p.DropTool(ctx, "t_app")
	if err := d.Import(ctx, "t_app", "unealta", f); err != nil {
		t.Fatal(err)
	}
	var owner, txt string
	site.QueryRow("SELECT tableowner FROM pg_tables WHERE tablename='notes'").Scan(&owner)
	site.QueryRow("SELECT txt FROM notes").Scan(&txt)
	if owner != "t_app" || txt != "salut" {
		t.Fatal(owner, txt)
	}
}
