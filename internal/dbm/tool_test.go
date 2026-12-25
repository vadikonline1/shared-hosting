package dbm

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestPostgresTool(t *testing.T) {
	dsn := os.Getenv("HPANEL_TEST_PG")
	if dsn == "" {
		t.Skip("HPANEL_TEST_PG not set")
	}
	ctx := context.Background()
	p, err := OpenPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"t_tool", "t_other"} {
		p.Drop(ctx, n, n)
		if err := p.Create(ctx, n, n, "parola-123"); err != nil {
			t.Fatal(err)
		}
		defer p.DropTool(ctx, n)
		defer p.Drop(ctx, n, n)
	}
	for range 2 { // again on every panel start
		if err := p.EnsureTool(ctx, "t_tool", "t_tool", "unealta"); err != nil {
			t.Fatal(err)
		}
	}
	if p.EnsureTool(ctx, `x"; --`, "t_tool", "p") == nil || p.EnsureTool(ctx, "t_tool", "t_tool", "a'b") == nil {
		t.Fatal("unsafe value accepted")
	}
	open := func(user, pass, db string) *sql.DB {
		u, _ := url.Parse(dsn)
		u.User, u.Path = url.UserPassword(user, pass), "/"+db
		c, err := sql.Open("pgx", u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	tool := open(ToolUser("t_tool"), "unealta", "t_tool")
	if _, err := tool.Exec("CREATE TABLE x(i int); INSERT INTO x VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	// What the tool makes belongs to the site.
	if _, err := open("t_tool", "parola-123", "t_tool").Exec("ALTER TABLE x ADD j int; DROP TABLE x"); err != nil {
		t.Fatal(err)
	}
	if err := open(ToolUser("t_tool"), "unealta", "t_other").Ping(); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("tool account reached another database: %v", err)
	}
	tool.Close()
	if err := p.Drop(ctx, "t_tool", "t_tool"); err != nil {
		t.Fatal(err)
	}
	if err := p.DropTool(ctx, "t_tool"); err != nil {
		t.Fatal(err)
	}
}

// Needs a MariaDB server: HPANEL_TEST_MARIADB='hpanel:pw@tcp(127.0.0.1:3306)/' (accounts are made for "%")
func TestMariaDBTool(t *testing.T) {
	dsn := os.Getenv("HPANEL_TEST_MARIADB")
	if dsn == "" {
		t.Skip("HPANEL_TEST_MARIADB not set")
	}
	ctx := context.Background()
	m, err := Open(dsn, "%")
	if err != nil {
		t.Fatal(err)
	}
	addr := dsn[strings.LastIndex(dsn, "@")+1:]
	for _, n := range []string{"t_a", "txa"} { // "_" is a wildcard in GRANT
		m.Drop(ctx, n, n)
		if err := m.Create(ctx, n, n, "parola-123"); err != nil {
			t.Fatal(err)
		}
		defer m.DropTool(ctx, n)
		defer m.Drop(ctx, n, n)
	}
	for range 2 {
		if err := m.EnsureTool(ctx, "t_a", "t_a", "unealta"); err != nil {
			t.Fatal(err)
		}
	}
	for user, pass := range map[string]string{ToolUser("t_a"): "unealta", "t_a": "parola-123"} {
		c, _ := sql.Open("mysql", user+":"+pass+"@"+addr+"t_a?multiStatements=true")
		if _, err := c.Exec("CREATE OR REPLACE VIEW v AS SELECT 1 AS one"); err != nil {
			t.Fatalf("%s: %v", user, err)
		}
		if _, err := c.Exec("SELECT * FROM txa.x"); err == nil || !strings.Contains(err.Error(), "denied") {
			t.Fatalf("%s reached txa: %v", user, err)
		}
		c.Close()
	}
	if err := m.DropTool(ctx, "t_a"); err != nil {
		t.Fatal(err)
	}
}
