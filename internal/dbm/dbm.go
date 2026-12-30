// Package dbm creates and drops MariaDB databases and users.
//
// The panel connects as the MariaDB account "hpanel". The installer grants
// it database-level privileges on every database (WITH GRANT OPTION, to
// give each site its own user), CREATE USER and SET USER, and revokes FILE,
// SUPER and the other server-level ones: it cannot read or write files,
// stop the server or change global settings.
package dbm

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/go-sql-driver/mysql"

	"github.com/vadikonline1/shared-hosting/internal/validate"
)

type Admin interface {
	Create(ctx context.Context, name, user, password string) error
	Drop(ctx context.Context, name, user string) error
}

type MariaDB struct {
	db   *sql.DB
	host string // host part of created accounts
}

func Open(dsn, userHost string) (*MariaDB, error) {
	db, err := sql.Open("mysql", dsn+"?interpolateParams=true")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if userHost == "" {
		userHost = "localhost"
	}
	return &MariaDB{db: db, host: userHost}, nil
}

// quote returns a backtick-quoted identifier. Names are checked against a
// strict pattern before they get here; the check is repeated as a guard.
func quote(name string) (string, error) {
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return "", fmt.Errorf("identificator nepermis: %q", name)
		}
	}
	if name == "" || len(name) > 64 {
		return "", fmt.Errorf("identificator nepermis: %q", name)
	}
	return "`" + name + "`", nil
}

// grantName escapes "_", a wildcard in GRANT: without it a right on a_b
// would also cover a database called axb.
func grantName(quoted string) string { return strings.ReplaceAll(quoted, "_", `\_`) }

func (m *MariaDB) Create(ctx context.Context, name, user, password string) error {
	qn, err := quote(name)
	if err != nil {
		return err
	}
	if _, err := quote(user); err != nil {
		return err
	}
	conn, err := m.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stmts := []struct {
		q    string
		args []any
	}{
		{"CREATE DATABASE " + qn + " CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", nil},
		{"CREATE USER ?@? IDENTIFIED BY ?", []any{user, m.host, password}},
		{"GRANT ALL PRIVILEGES ON " + grantName(qn) + ".* TO ?@?", []any{user, m.host}},
	}
	for i, s := range stmts {
		if _, err := conn.ExecContext(ctx, s.q, s.args...); err != nil {
			// Undo what was done so a retry starts clean.
			if i > 0 {
				_, _ = conn.ExecContext(ctx, "DROP DATABASE IF EXISTS "+qn)
			}
			if i > 1 {
				_, _ = conn.ExecContext(ctx, "DROP USER IF EXISTS ?@?", user, m.host)
			}
			return err
		}
	}
	return nil
}

func (m *MariaDB) Drop(ctx context.Context, name, user string) error {
	qn, err := quote(name)
	if err != nil {
		return err
	}
	if _, err := m.db.ExecContext(ctx, "DROP DATABASE IF EXISTS "+qn); err != nil {
		return err
	}
	_, err = m.db.ExecContext(ctx, "DROP USER IF EXISTS ?@?", user, m.host)
	return err
}

// Names builds the database and user names for a site: <slug>_<suffix>.
func Names(siteSlug, suffix string) (string, error) {
	s, err := validate.Ident(suffix)
	if err != nil {
		return "", err
	}
	return siteSlug + "_" + s, nil
}

// OpenAs connects to the server of dsn with another account, limited to
// what that account may do.
func OpenAs(dsn, name, user, password string) (*sql.DB, error) {
	c, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	c.User, c.Passwd, c.DBName = user, password, name
	c.InterpolateParams, c.MultiStatements, c.AllowAllFiles = true, false, false
	conn, err := mysql.NewConnector(c)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(4)
	return db, nil
}
