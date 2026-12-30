package wpimport

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"
)

// Replacer changes the old address and the old directory in texts, also
// inside PHP serialized data, where every text has its length in front.
type Replacer struct {
	host    *regexp.Regexp // nil = the address stays
	newHost string
	paths   [][2]string
	likes   []string // LIKE patterns that find rows worth reading
}

// NewReplacer: oldHost "" or equal to newHost leaves the address alone, and
// so does an empty oldPath for the directory.
func NewReplacer(oldHost, newHost, oldPath, newPath string) *Replacer {
	r := &Replacer{newHost: newHost}
	if oldHost != "" && oldHost != newHost {
		bare := strings.TrimPrefix(oldHost, "www.")
		// The slashes may be escaped (JSON) or encoded; "//" keeps e-mail
		// addresses out.
		r.host = regexp.MustCompile(`(?i)((?:\\*/){2}|%2F%2F)(?:www\.)?` + regexp.QuoteMeta(bare))
		r.likes = append(r.likes, "%"+likeEscape(bare)+"%")
	}
	if len(oldPath) > 1 && oldPath != newPath {
		r.paths = append(r.paths, [2]string{oldPath, newPath})
		if j := strings.ReplaceAll(oldPath, "/", `\/`); j != oldPath {
			r.paths = append(r.paths, [2]string{j, strings.ReplaceAll(newPath, "/", `\/`)})
		}
		r.likes = append(r.likes, "%"+likeEscape(oldPath[strings.LastIndex(oldPath, "/")+1:])+"%")
	}
	return r
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Active reports whether there is anything to replace.
func (r *Replacer) Active() bool { return r.host != nil || len(r.paths) > 0 }

// nameGoesOn: the text after a match still belongs to a longer name
// (old.md.example.com, /www/site-old).
func nameGoesOn(rest string) bool {
	word := func(c byte) bool {
		return c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	if rest == "" {
		return false
	}
	return word(rest[0]) || rest[0] == '.' && len(rest) > 1 && word(rest[1])
}

func (r *Replacer) plain(s string) string {
	for _, p := range r.paths {
		var b strings.Builder
		rest := s
		for {
			i := strings.Index(rest, p[0])
			if i < 0 {
				break
			}
			end := i + len(p[0])
			b.WriteString(rest[:i])
			if nameGoesOn(rest[end:]) {
				b.WriteString(p[0])
			} else {
				b.WriteString(p[1])
			}
			rest = rest[end:]
		}
		b.WriteString(rest)
		s = b.String()
	}
	if r.host == nil {
		return s
	}
	var b strings.Builder
	at := 0
	for _, m := range r.host.FindAllStringSubmatchIndex(s, -1) {
		if nameGoesOn(s[m[1]:]) {
			continue
		}
		b.WriteString(s[at:m[3]])
		b.WriteString(r.newHost)
		at = m[1]
	}
	b.WriteString(s[at:])
	return b.String()
}

// Text changes one stored value.
func (r *Replacer) Text(s string) string { return r.text(s, 0) }

func (r *Replacer) text(s string, depth int) string {
	if depth < 20 && len(s) > 3 && (s[1] == ':' || s[1] == ';') {
		p := &phpValue{s: s, r: r, depth: depth}
		if p.value(0) && strings.TrimSpace(s[p.i:]) == "" {
			return p.out.String() + s[p.i:]
		}
	}
	return r.plain(s)
}

// phpValue copies a PHP serialized value, with its texts replaced.
type phpValue struct {
	s     string
	i     int
	out   strings.Builder
	r     *Replacer
	depth int
}

func (p *phpValue) lit(t string) bool {
	if !strings.HasPrefix(p.s[p.i:], t) {
		return false
	}
	p.i += len(t)
	return true
}

// until reads up to (and past) c.
func (p *phpValue) until(c byte) (string, bool) {
	j := strings.IndexByte(p.s[p.i:], c)
	if j < 0 {
		return "", false
	}
	v := p.s[p.i : p.i+j]
	p.i += j + 1
	return v, true
}

func (p *phpValue) bytes() (string, bool) {
	t, ok := p.until(':')
	n, err := strconv.Atoi(t)
	if !ok || err != nil || n < 0 || !p.lit(`"`) || n > len(p.s)-p.i {
		return "", false
	}
	v := p.s[p.i : p.i+n]
	p.i += n
	return v, p.lit(`"`)
}

func (p *phpValue) value(nested int) bool {
	if p.i+1 >= len(p.s) || nested > 200 {
		return false
	}
	kind := p.s[p.i]
	switch kind {
	case 'N':
		p.out.WriteString("N;")
		return p.lit("N;")
	case 'b', 'i', 'd', 'R', 'r':
		p.i++
		if !p.lit(":") {
			return false
		}
		v, ok := p.until(';')
		if !ok || len(v) > 40 || strings.ContainsAny(v, "\"{}:") {
			return false
		}
		fmt.Fprintf(&p.out, "%c:%s;", kind, v)
		return true
	case 's', 'E':
		p.i++
		if !p.lit(":") {
			return false
		}
		v, ok := p.bytes()
		if !ok || !p.lit(";") {
			return false
		}
		if kind == 's' {
			v = p.r.text(v, p.depth+1)
		}
		fmt.Fprintf(&p.out, `%c:%d:"%s";`, kind, len(v), v)
		return true
	case 'a', 'O', 'C':
		p.i++
		if !p.lit(":") {
			return false
		}
		head := string(kind) + ":"
		if kind != 'a' {
			cls, ok := p.bytes()
			if !ok || !p.lit(":") {
				return false
			}
			head += fmt.Sprintf(`%d:"%s":`, len(cls), cls)
		}
		t, ok := p.until(':')
		n, err := strconv.Atoi(t)
		if !ok || err != nil || n < 0 || !p.lit("{") {
			return false
		}
		p.out.WriteString(head)
		if kind == 'C' { // the class's own format: only copied
			if n > len(p.s)-p.i {
				return false
			}
			fmt.Fprintf(&p.out, "%d:{%s}", n, p.s[p.i:p.i+n])
			p.i += n
			return p.lit("}")
		}
		fmt.Fprintf(&p.out, "%d:{", n)
		for range 2 * n {
			if !p.value(nested + 1) {
				return false
			}
		}
		p.out.WriteByte('}')
		return p.lit("}")
	}
	return false
}

func ident(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

// Tables lists the tables whose names start with prefix.
func Tables(ctx context.Context, db *sql.DB, prefix string) ([]string, error) {
	return strs(ctx, db, `SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME LIKE ? ORDER BY 1`, likeEscape(prefix)+"%")
}

func strs(ctx context.Context, db *sql.DB, q string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Option reads one row of WordPress's options.
func Option(ctx context.Context, db *sql.DB, prefix, name string) (string, error) {
	var v string
	err := db.QueryRowContext(ctx, "SELECT option_value FROM "+ident(prefix+"options")+" WHERE option_name=? LIMIT 1", name).Scan(&v)
	return v, err
}

// Address splits WordPress's own address in host and path.
func Address(raw string) (host, path string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", "", fmt.Errorf("adresa din baza de date nu e validă: %q", raw)
	}
	return strings.ToLower(u.Host), strings.Trim(u.Path, "/"), nil
}

// ReplaceAll applies r to every text column of the tables with the prefix.
// It returns the number of changed values and of those that did not fit in
// their column. The guid of posts stays: it is an identifier, not a link.
func ReplaceAll(ctx context.Context, db *sql.DB, prefix string, r *Replacer) (changed, tooLong int, err error) {
	if !r.Active() {
		return 0, 0, nil
	}
	tables, err := Tables(ctx, db, prefix)
	if err != nil {
		return 0, 0, err
	}
	for _, t := range tables {
		keys, err := strs(ctx, db, `SELECT COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME='PRIMARY' ORDER BY SEQ_IN_INDEX`, t)
		if err != nil {
			return changed, tooLong, err
		}
		cols, err := strs(ctx, db, `SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND DATA_TYPE IN ('char','varchar','tinytext','text','mediumtext','longtext') AND EXTRA NOT LIKE '%GENERATED%'`, t)
		if err != nil {
			return changed, tooLong, err
		}
		for _, c := range cols {
			if t == prefix+"posts" && c == "guid" {
				continue
			}
			n, long, err := replaceColumn(ctx, db, t, c, keys, r)
			changed, tooLong = changed+n, tooLong+long
			if err != nil {
				return changed, tooLong, fmt.Errorf("%s.%s: %w", t, c, err)
			}
		}
	}
	return changed, tooLong, nil
}

func replaceColumn(ctx context.Context, db *sql.DB, table, col string, keys []string, r *Replacer) (changed, tooLong int, err error) {
	var like []string
	var args []any
	for _, l := range r.likes {
		like, args = append(like, ident(col)+" LIKE ?"), append(args, l)
	}
	where := " WHERE " + strings.Join(like, " OR ")
	// Without a primary key, rows are found by the value itself.
	by := keys
	if len(by) == 0 {
		by = []string{col}
	}
	names, cond := make([]string, len(by)), make([]string, len(by))
	for i, k := range by {
		names[i], cond[i] = ident(k), ident(k)+"=?"
		if len(keys) == 0 {
			cond[i] = "BINARY " + cond[i]
		}
	}
	// The keys first: a table that locks as a whole (MyISAM) cannot be
	// changed while it is still being read.
	rows, err := db.QueryContext(ctx, "SELECT DISTINCT "+strings.Join(names, ",")+" FROM "+ident(table)+where, args...)
	if err != nil {
		return 0, 0, err
	}
	var found [][]any
	for rows.Next() {
		vals, ptrs := make([]sql.RawBytes, len(by)), make([]any, len(by))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			rows.Close()
			return 0, 0, err
		}
		id := make([]any, len(by))
		for i, v := range vals {
			id[i] = string(v)
		}
		found = append(found, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	at := " WHERE " + strings.Join(cond, " AND ")
	for _, id := range found {
		var old sql.NullString
		if err := db.QueryRowContext(ctx, "SELECT "+ident(col)+" FROM "+ident(table)+at+" LIMIT 1", id...).Scan(&old); err != nil {
			return changed, tooLong, err
		}
		now := r.Text(old.String)
		if !old.Valid || now == old.String {
			continue
		}
		_, err := db.ExecContext(ctx, "UPDATE "+ident(table)+" SET "+ident(col)+"=?"+at, append([]any{now}, id...)...)
		var me *mysql.MySQLError
		if errors.As(err, &me) && (me.Number == 1406 || me.Number == 1062) { // too long, or already there
			tooLong++
			continue
		}
		if err != nil {
			return changed, tooLong, err
		}
		changed++
	}
	return changed, tooLong, nil
}
