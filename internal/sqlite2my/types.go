package sqlite2my

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// SQLite lets any value in any column, so the type of a new column comes from
// its declaration and from what is really in it.

var (
	sizeRe    = regexp.MustCompile(`\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\)`)
	numRe     = regexp.MustCompile(`^[-+]?\d+(\.\d+)?$`)
	quotedRe  = regexp.MustCompile(`^'((?:[^']|'')*)'$`)
	zonedRe   = regexp.MustCompile(`(?:Z|[+-]\d\d:?\d\d)$`)
	layouts   = []string{"2006-01-02 15:04:05", "2006-01-02 15:04"} // a fraction is accepted too
	zoned     = []string{"2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05Z0700", "2006-01-02 15:04Z07:00"}
	textTypes = []string{"char", "varchar", "tinytext", "text", "mediumtext", "longtext", "binary", "varbinary", "tinyblob", "blob", "mediumblob", "longblob", "enum", "set", "json"}
)

const (
	dtLayout = "2006-01-02 15:04:05.999999"
	maxKey   = 3072 // bytes in an InnoDB index
	maxRow   = 60000
)

// datetime reads a date and time; one with a time zone becomes UTC.
func datetime(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 10 && s[10] == 'T' {
		s = s[:10] + " " + s[11:]
	}
	l := layouts
	if len(s) > 10 && zonedRe.MatchString(s[10:]) {
		l = zoned
	}
	for _, x := range l {
		if t, err := time.Parse(x, s); err == nil && t.Year() >= 1000 {
			return t.UTC().Format(dtLayout), true
		}
	}
	return "", false
}

func date(s string) bool {
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Year() >= 1000
}

// value prepares a value for its column.
func value(v any, to target) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	switch {
	case s == "" && to.null && !slices.Contains(textTypes, to.typ):
		return nil // SQLite lets any column be empty text
	case to.typ == "datetime" || to.typ == "timestamp":
		if d, ok := datetime(s); ok {
			return d
		}
	}
	return v
}

func chooseTypes(ctx context.Context, src *sql.DB, t *table) error {
	for _, c := range t.cols {
		if c.auto {
			c.typ = "BIGINT"
			continue
		}
		var err error
		if c.typ, err = chooseType(ctx, src, t.name, c); err != nil {
			return err
		}
	}
	// All VARCHAR columns together must fit in a row.
	total := 0
	for _, c := range t.cols {
		total += bytes(c.typ)
	}
	for _, c := range t.cols {
		if b := bytes(c.typ); total > maxRow && b > 0 && !c.keyed {
			total, c.typ = total-b, "LONGTEXT"
		}
	}
	return nil
}

func bytes(typ string) int {
	if !strings.HasPrefix(typ, "VARCHAR(") {
		return 0
	}
	n, _ := strconv.Atoi(strings.Trim(typ[7:], "()"))
	return 4*n + 2
}

func chooseType(ctx context.Context, src *sql.DB, tab string, c *column) (string, error) {
	n := lite(c.name)
	var ints, reals, texts, blobs, longest int
	var lo, hi sql.NullFloat64
	err := src.QueryRowContext(ctx, `SELECT coalesce(sum(typeof(`+n+`)='integer'),0), coalesce(sum(typeof(`+n+`)='real'),0), coalesce(sum(typeof(`+n+`)='text'),0),
		coalesce(sum(typeof(`+n+`)='blob'),0), coalesce(max(CASE WHEN typeof(`+n+`)<>'blob' THEN length(`+n+`) END),0),
		min(CASE WHEN typeof(`+n+`) IN ('integer','real') THEN `+n+`+0.0 END), max(CASE WHEN typeof(`+n+`) IN ('integer','real') THEN `+n+`+0.0 END) FROM `+lite(tab)).
		Scan(&ints, &reals, &texts, &blobs, &longest, &lo, &hi)
	if err != nil {
		return "", err
	}
	decl := strings.ToUpper(c.decl)
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(decl, w) })
	}
	size, scale := 0, 0
	if m := sizeRe.FindStringSubmatch(decl); m != nil {
		size, _ = strconv.Atoi(m[1])
		scale, _ = strconv.Atoi(m[2])
	}
	text := func() string {
		switch {
		case has("CHAR") && size >= longest && size > 0 && size <= 768:
			return fmt.Sprintf("VARCHAR(%d)", size)
		case (has("CHAR", "UUID") || c.keyed) && longest <= 255:
			return "VARCHAR(255)"
		}
		return "LONGTEXT"
	}
	binary := func() (string, error) {
		if !c.keyed {
			return "LONGBLOB", nil
		}
		var size int
		err := src.QueryRowContext(ctx, `SELECT coalesce(max(length(CAST(`+n+` AS BLOB))),0) FROM `+lite(tab)).Scan(&size)
		if err != nil || size > 255 {
			return "LONGBLOB", err
		}
		return "VARBINARY(255)", nil // a whole value fits in a key
	}
	when := ""
	switch {
	case has("DATETIME", "TIMESTAMP"):
		when = "DATETIME(6)"
	case has("DATE"):
		when = "DATE"
	}

	numbers := ints + reals
	switch {
	// PHP (PDO) stores binary data as text, even in a BLOB column.
	case blobs > 0, texts > 0 && has("BLOB"):
		return binary()
	case texts > 0 && numbers == 0 && when != "":
		ok, err := allDates(ctx, src, tab, c, when == "DATE")
		if err != nil || ok {
			return when, err
		}
		fallthrough
	case texts > 0:
		if ok, err := allUTF8(ctx, src, tab, c); err != nil {
			return "", err
		} else if !ok {
			return binary()
		}
		return text(), nil
	case numbers == 0 && when != "":
		return when, nil
	case numbers == 0 && has("BLOB"):
		return binary()
	case numbers == 0 && (decl == "" || has("CHAR", "TEXT", "CLOB", "JSON", "UUID", "TIME")):
		return text(), nil
	case has("BOOL") && reals == 0 && lo.Float64 >= 0 && hi.Float64 <= 1:
		return "TINYINT(1)", nil
	case reals == 0 && (has("INT") || ints > 0 && !has("DEC", "NUM", "REAL", "FLOA", "DOUB")):
		return "BIGINT", nil
	case has("DEC", "NUM") && size > 0 && size <= 65 && scale <= min(size, 30):
		// Only if nothing would be rounded.
		var bad int
		err := src.QueryRowContext(ctx, `SELECT count(*) FROM `+lite(tab)+` WHERE abs(`+n+` - round(`+n+`, ?)) > 1e-9 * max(1, abs(`+n+`)) OR abs(`+n+`) >= ?`, scale, math.Pow10(size-scale)).Scan(&bad)
		if err != nil || bad == 0 {
			return fmt.Sprintf("DECIMAL(%d,%d)", size, scale), err
		}
	}
	if reals == 0 && max(math.Abs(lo.Float64), math.Abs(hi.Float64)) > 1<<53 {
		return "BIGINT", nil
	}
	return "DOUBLE", nil
}

// allUTF8 reports whether MariaDB can keep the texts of a column as text.
func allUTF8(ctx context.Context, src *sql.DB, tab string, c *column) (bool, error) {
	rs, err := src.QueryContext(ctx, "SELECT +"+lite(c.name)+" FROM "+lite(tab)+" WHERE typeof("+lite(c.name)+")='text'")
	if err != nil {
		return false, err
	}
	defer rs.Close()
	for rs.Next() {
		var s sql.RawBytes
		if err := rs.Scan(&s); err != nil {
			return false, err
		}
		if !utf8.Valid(s) {
			return false, nil
		}
	}
	return true, rs.Err()
}

func allDates(ctx context.Context, src *sql.DB, tab string, c *column, day bool) (bool, error) {
	rs, err := src.QueryContext(ctx, "SELECT +"+lite(c.name)+" FROM "+lite(tab)+" WHERE "+lite(c.name)+" IS NOT NULL")
	if err != nil {
		return false, err
	}
	defer rs.Close()
	for rs.Next() {
		var s string
		if err := rs.Scan(&s); err != nil {
			return false, err
		}
		ok := s == "" && !c.notNull
		if !ok && day {
			ok = date(s)
		} else if !ok {
			_, ok = datetime(s)
		}
		if !ok {
			return false, nil
		}
	}
	return true, rs.Err()
}

// defaultOf writes a column's default for MariaDB ("" = none that it knows).
func defaultOf(c *column) string {
	d := strings.TrimSpace(c.def)
	for strings.HasPrefix(d, "(") && strings.HasSuffix(d, ")") {
		d = strings.TrimSpace(d[1 : len(d)-1])
	}
	when := strings.HasPrefix(c.typ, "DATE")
	switch up := strings.ToUpper(d); {
	case d == "" || up == "NULL" || c.typ == "LONGBLOB":
		return ""
	case up == "CURRENT_TIMESTAMP" || up == "DATETIME('NOW')":
		if c.typ == "DATETIME(6)" {
			return " DEFAULT CURRENT_TIMESTAMP(6)"
		}
		return ""
	case when:
		return ""
	case up == "TRUE":
		return " DEFAULT 1"
	case up == "FALSE":
		return " DEFAULT 0"
	case numRe.MatchString(d):
		return " DEFAULT " + d
	}
	if m := quotedRe.FindStringSubmatch(d); m != nil {
		return " DEFAULT '" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(strings.ReplaceAll(m[1], "''", "'")) + "'"
	}
	return ""
}

func create(ctx context.Context, conn *sql.Conn, t *table) error {
	def := func(defaults bool) string {
		var l []string
		for _, c := range t.cols {
			s := my(c.name) + " " + c.typ
			switch {
			case c.auto:
				s += " NOT NULL AUTO_INCREMENT PRIMARY KEY"
			case c.notNull || c.pk > 0:
				s += " NOT NULL"
			default:
				s += " NULL"
			}
			if defaults && !c.auto {
				s += defaultOf(c)
			}
			l = append(l, s)
		}
		return "CREATE TABLE " + my(t.name) + " (" + strings.Join(l, ", ") + ") ENGINE=InnoDB"
	}
	_, err := conn.ExecContext(ctx, def(true))
	if err != nil && ctx.Err() == nil {
		_, err = conn.ExecContext(ctx, def(false)) // a default that doesn't fit its type
	}
	return err
}

// indexed lists columns for an index; long texts only by their beginning.
func (t *table) indexed(cols []string) (out string, whole bool) {
	types, total := map[string]string{}, 0
	for _, c := range t.cols {
		types[strings.ToLower(c.name)] = c.typ
	}
	for _, c := range cols {
		total += max(bytes(types[strings.ToLower(c)]), 8)
	}
	whole = true
	return list(cols, func(c string) string {
		typ := types[strings.ToLower(c)]
		if strings.HasPrefix(typ, "LONG") || total > maxKey && bytes(typ) > 4*100 {
			whole = false
			return my(c) + "(100)"
		}
		return my(c)
	}), whole
}

// keys adds the primary key and the indexes of a new table, after its rows.
func keys(ctx context.Context, conn *sql.Conn, t *table) (notes []string) {
	if p := t.primary(); len(p) > 0 && !p[0].auto {
		var names []string
		for _, c := range p {
			names = append(names, c.name)
		}
		cols, whole := t.indexed(names)
		err := fmt.Errorf("cheia e prea lungă")
		if whole {
			_, err = conn.ExecContext(ctx, "ALTER TABLE "+my(t.name)+" ADD PRIMARY KEY ("+cols+")")
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s nu are cheie primară (%v)", t.name, err))
		}
	}
	for _, i := range t.indexes {
		name := i.name
		if strings.HasPrefix(name, "sqlite_") || len(name) > 64 {
			name = "" // MariaDB picks one
		} else {
			name = my(name)
		}
		cols, whole := t.indexed(i.cols)
		if i.unique {
			if whole {
				_, err := conn.ExecContext(ctx, "ALTER TABLE "+my(t.name)+" ADD UNIQUE INDEX "+name+" ("+cols+")")
				if err == nil {
					continue
				}
			} else if _, err := conn.ExecContext(ctx, "ALTER TABLE "+my(t.name)+" ADD UNIQUE INDEX "+name+" ("+list(i.cols, my)+") USING HASH"); err == nil {
				continue // too long for a usual one; MariaDB compares the whole values
			}
			// Most often values that differ only by case or accents.
			notes = append(notes, fmt.Sprintf("%s (%s) nu mai e unic", t.name, strings.Join(i.cols, ", ")))
		}
		if _, err := conn.ExecContext(ctx, "ALTER TABLE "+my(t.name)+" ADD INDEX "+name+" ("+cols+")"); err != nil {
			notes = append(notes, fmt.Sprintf("indexul %s din %s: %v", i.name, t.name, err))
		}
	}
	return notes
}

func foreignKeys(ctx context.Context, conn *sql.Conn, t *table, all []*table) (notes []string) {
	for _, f := range t.fks {
		to := f.to
		if i := slices.IndexFunc(all, func(x *table) bool { return strings.EqualFold(x.name, f.table) }); i >= 0 {
			f.table = all[i].name
			if len(to) == 0 {
				for _, c := range all[i].primary() {
					to = append(to, c.name)
				}
			}
		}
		q := "ALTER TABLE " + my(t.name) + " ADD FOREIGN KEY (" + list(f.from, my) + ") REFERENCES " + my(f.table) + " (" + list(to, my) + ")"
		for _, a := range [][2]string{{" ON DELETE ", f.delete}, {" ON UPDATE ", f.update}} {
			if slices.Contains([]string{"CASCADE", "SET NULL", "RESTRICT"}, a[1]) {
				q += a[0] + a[1]
			}
		}
		if _, err := conn.ExecContext(ctx, q); err != nil {
			notes = append(notes, fmt.Sprintf("legătura %s → %s nu s-a putut crea", t.name, f.table))
		}
	}
	return notes
}
