// Package sqlite2my copies the tables of a SQLite file into a MariaDB
// database. Tables that are missing there are created; the rows of those that
// exist are replaced, all in one transaction.
package sqlite2my

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	_ "modernc.org/sqlite"
)

// Magic is how every SQLite file begins.
const Magic = "SQLite format 3\x00"

// Is reports whether r starts like a SQLite file.
func Is(r io.Reader) bool {
	b := make([]byte, len(Magic))
	_, err := io.ReadFull(r, b)
	return err == nil && string(b) == Magic
}

// Result is what a copy did.
type Result struct {
	Tables, Rows int
	Created      []string // tables that were not there
	Notes        []string // what was left out or changed
}

func (r Result) String() string {
	s := fmt.Sprintf("%d rânduri în %d tabele", r.Rows, r.Tables)
	if len(r.Created) > 0 {
		s += ", din care tabele noi: " + short(r.Created)
	}
	if len(r.Notes) > 0 {
		s += ". De verificat: " + strings.Join(r.Notes[:min(len(r.Notes), 5)], "; ")
		if n := len(r.Notes) - 5; n > 0 {
			s += fmt.Sprintf(" și încă %d", n)
		}
	}
	if r := []rune(s); len(r) > 900 { // it is shown from a cookie
		s = string(r[:900]) + "…"
	}
	return s
}

func short(l []string) string {
	if len(l) > 8 {
		return strings.Join(l[:8], ", ") + fmt.Sprintf(" și încă %d", len(l)-8)
	}
	return strings.Join(l, ", ")
}

// Open opens a private copy of a file that is not trusted: nothing in its
// schema may call functions with side effects, and damaged pages are refused.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Opaque: (&url.URL{Path: path}).EscapedPath(), RawQuery: "mode=rw&_pragma=trusted_schema(0)&_pragma=cell_size_check(1)&_pragma=mmap_size(0)&_pragma=query_only(1)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	var ok string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&ok); err != nil || ok != "ok" {
		db.Close()
		if err == nil {
			err = errors.New(ok)
		}
		return nil, fmt.Errorf("fișierul SQLite e deteriorat: %w", err)
	}
	return db, nil
}

type column struct {
	name, decl, def string
	notNull         bool
	pk              int
	keyed           bool   // in a key, an index or a foreign key
	typ             string // in MariaDB, for a new table
	auto            bool
}

type index struct {
	name   string
	unique bool
	cols   []string
}

type foreign struct {
	table, update, delete string
	from, to              []string
}

type table struct {
	name    string
	cols    []*column
	indexes []index
	fks     []foreign
	rows    int
	into    map[string]target // nil: to be created
}

type target struct {
	name, typ string
	null, gen bool
}

func lite(n string) string { return `"` + strings.ReplaceAll(n, `"`, `""`) + `"` }
func my(n string) string   { return "`" + strings.ReplaceAll(n, "`", "``") + "`" }
func list(l []string, f func(string) string) string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = f(s)
	}
	return strings.Join(out, ",")
}

// keepRows are the tables where a framework notes which migrations ran: in an
// existing database they describe its own tables, not the old ones.
var keepRows = []string{"migrations", "django_migrations", "alembic_version"}

// Copy copies every table of src into dst.
func Copy(ctx context.Context, src, dst *sql.DB) (res Result, err error) {
	tables, notes, err := read(ctx, src)
	if err != nil {
		return res, err
	}
	if len(tables) == 0 {
		return res, errors.New("fișierul SQLite nu are tabele")
	}
	res.Notes = notes

	conn, err := dst.Conn(ctx) // session variables and the transaction
	if err != nil {
		return res, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET NAMES utf8mb4"); err != nil {
		return res, err
	}
	if _, err := conn.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=0, UNIQUE_CHECKS=1, sql_mode='STRICT_ALL_TABLES,NO_AUTO_VALUE_ON_ZERO,NO_ENGINE_SUBSTITUTION'"); err != nil {
		return res, err
	}
	have, err := targets(ctx, conn)
	if err != nil {
		return res, err
	}

	// Everything that can be refused is checked before the first change.
	var todo []*table
	for _, t := range tables {
		if t.into = have[t.name]; t.into != nil {
			if slices.Contains(keepRows, t.name) {
				continue
			}
			for _, c := range t.cols {
				if _, ok := t.into[strings.ToLower(c.name)]; !ok && t.rows > 0 {
					return res, fmt.Errorf("tabelul %s există deja în bază, dar fără coloana %s: fișierul e al altei versiuni a aplicației. Alege o bază goală", t.name, c.name)
				}
			}
		} else if err := chooseTypes(ctx, src, t); err != nil {
			return res, fmt.Errorf("tabelul %s: %w", t.name, err)
		}
		todo = append(todo, t)
	}

	// MariaDB can't undo CREATE TABLE in a transaction.
	defer func() {
		if err != nil {
			c := context.WithoutCancel(ctx)
			for _, n := range slices.Backward(res.Created) {
				_, _ = dst.ExecContext(c, "DROP TABLE IF EXISTS "+my(n))
			}
			res = Result{}
		}
	}()
	for _, t := range todo {
		if t.into != nil {
			continue
		}
		if err := create(ctx, conn, t); err != nil {
			return res, fmt.Errorf("tabelul %s: %w", t.name, err)
		}
		res.Created = append(res.Created, t.name)
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }() // runs before the tables are dropped
	for _, t := range todo {
		if t.into != nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+my(t.name)); err != nil {
				return res, fmt.Errorf("tabelul %s: %w", t.name, err)
			}
		}
		if err := rows(ctx, src, tx, t); err != nil {
			return res, fmt.Errorf("tabelul %s: %w", t.name, err)
		}
		res.Tables++
		res.Rows += t.rows
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}

	// The rows are in: what fails from here on is only reported.
	for _, t := range todo {
		if t.into == nil {
			res.Notes = append(res.Notes, keys(ctx, conn, t)...)
		}
	}
	if _, err := conn.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=1"); err == nil {
		for _, t := range todo {
			if t.into == nil {
				res.Notes = append(res.Notes, foreignKeys(ctx, conn, t, tables)...)
			}
		}
	}
	return res, nil
}

func targets(ctx context.Context, conn *sql.Conn) (map[string]map[string]target, error) {
	rs, err := conn.QueryContext(ctx, `SELECT c.table_name, c.column_name, c.data_type, c.is_nullable, c.extra, t.table_type
		FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		WHERE c.table_schema = DATABASE()`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]map[string]target{}
	for rs.Next() {
		var tab, col, typ, null, extra, kind string
		if err := rs.Scan(&tab, &col, &typ, &null, &extra, &kind); err != nil {
			return nil, err
		}
		if out[tab] == nil {
			out[tab] = map[string]target{}
		}
		out[tab][strings.ToLower(col)] = target{col, strings.ToLower(typ), null == "YES", strings.Contains(strings.ToUpper(extra), "GENERATED")}
	}
	return out, rs.Err()
}

// read describes the tables of the file.
func read(ctx context.Context, src *sql.DB) (out []*table, notes []string, err error) {
	rs, err := src.QueryContext(ctx, "SELECT type, name, coalesce(sql,'') FROM sqlite_master WHERE type IN ('table','view','trigger') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY rowid")
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	var names, virtual []string
	left := map[string]int{}
	for rs.Next() {
		var typ, name, text string
		if err := rs.Scan(&typ, &name, &text); err != nil {
			return nil, nil, err
		}
		switch {
		case typ != "table":
			left[typ]++
		case strings.HasPrefix(strings.ToUpper(strings.Join(strings.Fields(text), " ")), "CREATE VIRTUAL"):
			virtual = append(virtual, name)
		default:
			names = append(names, name)
		}
	}
	if err := rs.Err(); err != nil {
		return nil, nil, err
	}
	if n := left["view"]; n > 0 {
		notes = append(notes, fmt.Sprintf("%d view-uri nu se mută", n))
	}
	if n := left["trigger"]; n > 0 {
		notes = append(notes, fmt.Sprintf("%d triggere nu se mută", n))
	}
	if len(virtual) > 0 {
		notes = append(notes, "indexurile de căutare nu se mută: "+short(virtual))
	}
	for _, n := range names {
		// A search index keeps its data in tables named after it.
		if slices.ContainsFunc(virtual, func(v string) bool { return strings.HasPrefix(n, v+"_") }) {
			continue
		}
		t, more, err := describe(ctx, src, n)
		if err != nil {
			return nil, nil, fmt.Errorf("tabelul %s: %w", n, err)
		}
		out, notes = append(out, t), append(notes, more...)
	}
	return out, notes, nil
}

func describe(ctx context.Context, src *sql.DB, name string) (*table, []string, error) {
	t := &table{name: name}
	var notes []string
	if err := src.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+lite(name)).Scan(&t.rows); err != nil {
		return nil, nil, err
	}
	rs, err := src.QueryContext(ctx, `SELECT name, type, "notnull", coalesce(dflt_value,''), pk FROM pragma_table_xinfo(?) WHERE hidden <> 1 ORDER BY cid`, name)
	if err != nil {
		return nil, nil, err
	}
	defer rs.Close()
	by := map[string]*column{}
	for rs.Next() {
		c := &column{}
		if err := rs.Scan(&c.name, &c.decl, &c.notNull, &c.def, &c.pk); err != nil {
			return nil, nil, err
		}
		c.keyed = c.pk > 0
		t.cols, by[strings.ToLower(c.name)] = append(t.cols, c), c
	}
	if err := rs.Err(); err != nil {
		return nil, nil, err
	}
	if p := t.primary(); len(p) == 1 && strings.EqualFold(p[0].decl, "INTEGER") {
		p[0].auto = true
	}

	ix, err := src.QueryContext(ctx, `SELECT l.name, l."unique", l.partial, x.name FROM pragma_index_list(?) l JOIN pragma_index_info(l.name) x WHERE l.origin <> 'pk' ORDER BY l.seq, x.seqno`, name)
	if err != nil {
		return nil, nil, err
	}
	defer ix.Close()
	skip := map[string]bool{}
	for ix.Next() {
		var n string
		var unique, partial bool
		var col sql.NullString
		if err := ix.Scan(&n, &unique, &partial, &col); err != nil {
			return nil, nil, err
		}
		if partial || !col.Valid { // on a condition or an expression
			if !skip[n] {
				notes = append(notes, "indexul "+n+" din "+name+" nu are echivalent")
			}
			skip[n] = true
			continue
		}
		if k := len(t.indexes); k == 0 || t.indexes[k-1].name != n {
			t.indexes = append(t.indexes, index{name: n, unique: unique})
		}
		i := &t.indexes[len(t.indexes)-1]
		i.cols = append(i.cols, col.String)
		if c := by[strings.ToLower(col.String)]; c != nil {
			c.keyed = true
		}
	}
	if err := ix.Err(); err != nil {
		return nil, nil, err
	}
	t.indexes = slices.DeleteFunc(t.indexes, func(i index) bool { return skip[i.name] })

	fk, err := src.QueryContext(ctx, `SELECT id, "table", "from", coalesce("to",''), on_update, on_delete FROM pragma_foreign_key_list(?) ORDER BY id, seq`, name)
	if err != nil {
		return nil, nil, err
	}
	defer fk.Close()
	last := -1
	for fk.Next() {
		var id int
		var f foreign
		var from, to string
		if err := fk.Scan(&id, &f.table, &from, &to, &f.update, &f.delete); err != nil {
			return nil, nil, err
		}
		if id != last {
			t.fks, last = append(t.fks, f), id
		}
		x := &t.fks[len(t.fks)-1]
		x.from = append(x.from, from)
		if to != "" {
			x.to = append(x.to, to)
		}
		if c := by[strings.ToLower(from)]; c != nil {
			c.keyed = true
		}
	}
	return t, notes, fk.Err()
}

func (t *table) primary() (out []*column) {
	for _, c := range t.cols {
		if c.pk > 0 {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b *column) int { return a.pk - b.pk })
	return out
}

// rows copies the rows of one table.
func rows(ctx context.Context, src *sql.DB, tx *sql.Tx, t *table) error {
	if t.rows == 0 {
		return nil
	}
	var from, to []string
	var into []target
	for _, c := range t.cols {
		x := target{name: c.name, typ: strings.ToLower(strings.SplitN(c.typ, "(", 2)[0]), null: !c.notNull}
		if t.into != nil {
			x = t.into[strings.ToLower(c.name)]
		}
		if x.gen {
			continue
		}
		// "+" hides the declared type, or the driver would guess dates.
		from, to, into = append(from, "+"+lite(c.name)), append(to, x.name), append(into, x)
	}
	rs, err := src.QueryContext(ctx, "SELECT "+strings.Join(from, ",")+" FROM "+lite(t.name))
	if err != nil {
		return err
	}
	defer rs.Close()
	head := "INSERT INTO " + my(t.name) + " (" + list(to, my) + ") VALUES "
	one := "(" + strings.TrimSuffix(strings.Repeat("?,", len(to)), ",") + ")"
	var args []any
	size, n, done := 0, 0, 0
	flush := func() error {
		if n == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, head+strings.TrimSuffix(strings.Repeat(one+",", n), ","), args...); err != nil {
			return fmt.Errorf("rândurile %d-%d: %w", done+1, done+n, err)
		}
		done, n, size, args = done+n, 0, 0, args[:0]
		return nil
	}
	vals, ptr := make([]any, len(to)), make([]any, len(to))
	for i := range vals {
		ptr[i] = &vals[i]
	}
	for rs.Next() {
		if err := rs.Scan(ptr...); err != nil {
			return err
		}
		for i, v := range vals {
			v = value(v, into[i])
			switch x := v.(type) {
			case string:
				size += len(x)
			case []byte:
				v = slices.Clone(x)
				size += len(x)
			}
			args = append(args, v)
		}
		if n++; n >= 200 || size > 1<<20 || len(args)+len(to) > 60000 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := rs.Err(); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	if done != t.rows {
		return fmt.Errorf("%d rânduri în SQLite, dar %d copiate", t.rows, done)
	}
	return nil
}
