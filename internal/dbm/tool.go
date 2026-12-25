package dbm

import (
	"context"
	"fmt"
	"strings"
)

// Tooler prepares the account phpMyAdmin or pgAdmin uses for one database.
type Tooler interface {
	// EnsureTool creates (or updates) the tool account of a database, with
	// access to that database only.
	EnsureTool(ctx context.Context, name, owner, password string) error
	// DropTool removes it.
	DropTool(ctx context.Context, name string) error
}

// ToolUser is the account phpMyAdmin and pgAdmin use for a database. The
// site's own account is left alone: its password is not stored anywhere.
// Site names have no "-", so no site can own such a name.
func ToolUser(name string) string { return name + "-panel" }

func checkToolArgs(password string, names ...string) error {
	for _, n := range names {
		if _, err := quote(n); err != nil {
			return err
		}
	}
	if password == "" || strings.ContainsAny(password, "'\\\x00\n\r") {
		return fmt.Errorf("parolă invalidă")
	}
	return nil
}

// EnsureTool: the account stays between uses, because views, triggers and
// routines made in phpMyAdmin name it as their DEFINER.
func (m *MariaDB) EnsureTool(ctx context.Context, name, owner, password string) error {
	if err := checkToolArgs(password, name, owner); err != nil {
		return err
	}
	qn, _ := quote(name)
	user := ToolUser(name)
	for _, s := range []struct {
		q    string
		args []any
	}{
		{"CREATE USER IF NOT EXISTS ?@? IDENTIFIED BY ?", []any{user, m.host, password}},
		{"ALTER USER ?@? IDENTIFIED BY ?", []any{user, m.host, password}},
		{"GRANT ALL PRIVILEGES ON " + grantName(qn) + ".* TO ?@?", []any{user, m.host}},
	} {
		if _, err := m.db.ExecContext(ctx, s.q, s.args...); err != nil {
			return fmt.Errorf("mariadb: %w", err)
		}
	}
	return nil
}

func (m *MariaDB) DropTool(ctx context.Context, name string) error {
	if _, err := quote(name); err != nil {
		return err
	}
	_, err := m.db.ExecContext(ctx, "DROP USER IF EXISTS ?@?", ToolUser(name), m.host)
	return err
}

// EnsureTool: the account is a member of the database's owner and becomes
// that role at login, so what is made in pgAdmin belongs to the site.
func (p *Postgres) EnsureTool(ctx context.Context, name, owner, password string) error {
	if err := checkToolArgs(password, name, owner); err != nil {
		return err
	}
	qo, _ := pgIdent(owner)
	qt := `"` + ToolUser(name) + `"`
	var exists bool
	if err := p.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)", ToolUser(name)).Scan(&exists); err != nil {
		return fmt.Errorf("postgresql: %w", err)
	}
	qa, err := pgIdent(p.admin)
	if err != nil {
		return err
	}
	verb := "ALTER"
	if !exists {
		verb = "CREATE"
	}
	for _, s := range []string{
		verb + " ROLE " + qt + " LOGIN PASSWORD " + pgLiteral(password),
		"GRANT " + qo + " TO " + qt,
		// So the panel can close its sessions when the database is deleted.
		"GRANT " + qt + " TO " + qa,
		"ALTER ROLE " + qt + " SET role = " + pgLiteral(owner),
	} {
		if _, err := p.db.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("postgresql: %w", err)
		}
	}
	return nil
}

func (p *Postgres) DropTool(ctx context.Context, name string) error {
	if _, err := quote(name); err != nil {
		return err
	}
	_, err := p.db.ExecContext(ctx, `DROP ROLE IF EXISTS "`+ToolUser(name)+`"`)
	return err
}
