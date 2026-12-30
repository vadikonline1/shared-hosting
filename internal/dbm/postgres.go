package dbm

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/vadikonline1/shared-hosting/internal/sqldump"
)

// Postgres manages PostgreSQL databases. The panel connects as the role
// "hpanel" (CREATEDB CREATEROLE, not superuser). Each site database gets
// its own login role that owns it; hpanel is made a member of that role so
// it can dump and import it. PUBLIC cannot connect to site databases.
type Postgres struct {
	db    *sql.DB
	admin string // the panel's role
}

// OpenPostgres connects with a URL DSN, e.g.
// postgres://hpanel:secret@127.0.0.1:5432/postgres?sslmode=disable
func OpenPostgres(dsn string) (*Postgres, error) {
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil {
		return nil, fmt.Errorf("DSN PostgreSQL invalid")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	return &Postgres{db: db, admin: u.User.Username()}, nil
}

func pgIdent(name string) (string, error) {
	if _, err := quote(name); err != nil { // same strict pattern as MariaDB
		return "", err
	}
	return `"` + name + `"`, nil
}

func pgLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (p *Postgres) Create(ctx context.Context, name, user, password string) error {
	qn, err := pgIdent(name)
	if err != nil {
		return err
	}
	qu, err := pgIdent(user)
	if err != nil {
		return err
	}
	qa, err := pgIdent(p.admin)
	if err != nil {
		return err
	}
	if strings.ContainsAny(password, "\x00\n\r") {
		return fmt.Errorf("parolă invalidă")
	}
	stmts := []string{
		"CREATE ROLE " + qu + " LOGIN PASSWORD " + pgLiteral(password),
		"GRANT " + qu + " TO " + qa,
		"CREATE DATABASE " + qn + " OWNER " + qu + " ENCODING 'UTF8' TEMPLATE template0",
		"REVOKE ALL ON DATABASE " + qn + " FROM PUBLIC",
	}
	for i, s := range stmts {
		if _, err := p.db.ExecContext(ctx, s); err != nil {
			if i >= 3 {
				_, _ = p.db.ExecContext(ctx, "DROP DATABASE IF EXISTS "+qn+" WITH (FORCE)")
			}
			if i >= 1 {
				_, _ = p.db.ExecContext(ctx, "DROP ROLE IF EXISTS "+qu)
			}
			return fmt.Errorf("postgresql: %w", err)
		}
	}
	return nil
}

func (p *Postgres) Drop(ctx context.Context, name, user string) error {
	qn, err := pgIdent(name)
	if err != nil {
		return err
	}
	qu, err := pgIdent(user)
	if err != nil {
		return err
	}
	if _, err := p.db.ExecContext(ctx, "DROP DATABASE IF EXISTS "+qn+" WITH (FORCE)"); err != nil {
		return err
	}
	_, err = p.db.ExecContext(ctx, "DROP ROLE IF EXISTS "+qu)
	return err
}

// PGDumper runs pg_dump / psql as the panel role. The password travels in
// PGPASSWORD (child environment only).
type PGDumper struct {
	DSN string
	// Tool makes the account that imports use: it reaches one database only.
	Tool Tooler
}

func (d *PGDumper) env(extra ...string) ([]string, []string, error) {
	u, err := url.Parse(d.DSN)
	if err != nil || u.User == nil {
		return nil, nil, fmt.Errorf("DSN PostgreSQL invalid")
	}
	pw, _ := u.User.Password()
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "5432"
	}
	args := []string{"--host=" + host, "--port=" + port, "--username=" + u.User.Username(), "--no-password"}
	env := append([]string{"PATH=" + os.Getenv("PATH"), "PGPASSWORD=" + pw, "PGSSLMODE=" + firstNonEmpty(u.Query().Get("sslmode"), "prefer")}, extra...)
	return args, env, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Dump writes a plain SQL dump (without ownership statements, so it can be
// imported into another database).
func (d *PGDumper) Dump(ctx context.Context, name, path string) error {
	if _, err := pgIdent(name); err != nil {
		return err
	}
	args, env, err := d.env()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	cmd := exec.CommandContext(ctx, bin("pg_dump"), append(args, "--no-owner", "--no-privileges", "--dbname="+name)...)
	var stderr bytes.Buffer
	cmd.Env, cmd.Stdout, cmd.Stderr = env, f, &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pg_dump %s: %v: %s", name, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return f.Sync()
}

// Import loads SQL from r into a database. The database's tool account
// becomes the owner's role at login, so the objects belong to the site.
func (d *PGDumper) Import(ctx context.Context, name string, r io.Reader) error {
	pass := toolPassword()
	if err := d.Tool.EnsureTool(ctx, name, name, pass); err != nil {
		return err
	}
	cfg, err := pgconn.ParseConfig(d.DSN)
	if err != nil {
		return err
	}
	cfg.User, cfg.Password, cfg.Database = ToolUser(name), pass, name
	conn, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	if err := sqldump.ImportPostgres(ctx, conn, r); err != nil {
		return fmt.Errorf("import %s: %w", name, err)
	}
	return nil
}
