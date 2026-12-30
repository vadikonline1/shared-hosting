// Package sqldump runs SQL dumps through the database drivers. The mariadb
// and psql programs also obey "\! command" lines, which would run on the
// server as the panel.
package sqldump

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/go-sql-driver/mysql"
)

const maxStatement = 256 << 20

// splitter cuts a dump into statements. Comments are dropped, except the
// /*! ... */ ones, which the server runs.
type splitter struct {
	r     *bufio.Reader
	delim string
}

func newSplitter(r io.Reader) *splitter {
	return &splitter{r: bufio.NewReaderSize(r, 1<<20), delim: ";"}
}

func (s *splitter) peek(p string) bool {
	b, _ := s.r.Peek(len(p))
	return string(b) == p
}

// skipTo drops everything up to and including end.
func (s *splitter) skipTo(end string) error {
	last := end[len(end)-1]
	tail := make([]byte, 0, len(end))
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return err
		}
		if len(tail) == len(end) {
			copy(tail, tail[1:])
			tail = tail[:len(end)-1]
		}
		tail = append(tail, c)
		if c == last && string(tail) == end {
			return nil
		}
	}
}

// next returns the next statement without its delimiter, or io.EOF.
func (s *splitter) next() (string, error) {
	var b bytes.Buffer
	code := 0 // where the text outside string literals started
	flush := func() {
		if fixed, ok := portable(b.Bytes()[code:]); ok {
			b.Truncate(code)
			b.WriteString(fixed)
		}
		code = b.Len()
	}
	for {
		if b.Len() > maxStatement {
			return "", errors.New("o comandă SQL depășește 256 MB")
		}
		blank := len(bytes.TrimSpace(b.Bytes())) == 0 && b.Len() < 1024
		if blank {
			if p, _ := s.r.Peek(10); len(p) == 10 && strings.EqualFold(string(p[:9]), "DELIMITER") && (p[9] == ' ' || p[9] == '\t') {
				line, err := s.r.ReadString('\n')
				if d := strings.TrimSpace(line[9:]); d != "" {
					s.delim = d
				}
				b.Reset()
				if err != nil {
					return "", err
				}
				continue
			}
		}
		if s.peek(s.delim) {
			_, _ = s.r.Discard(len(s.delim))
			flush()
			if q := strings.TrimSpace(b.String()); q != "" {
				return q, nil
			}
			b.Reset()
			code = 0
			continue
		}
		c, err := s.r.ReadByte()
		if err == io.EOF {
			flush()
			if q := strings.TrimSpace(b.String()); q != "" {
				return q, nil
			}
			return "", io.EOF
		}
		if err != nil {
			return "", err
		}
		switch c {
		case '\'', '"':
			flush()
			b.WriteByte(c)
			if err := s.quoted(&b, c, true); err != nil {
				return "", err
			}
			code = b.Len()
		case '`':
			b.WriteByte(c)
			if err := s.quoted(&b, c, false); err != nil {
				return "", err
			}
		case '#':
			err = s.skipTo("\n")
			b.WriteByte('\n')
		case '-':
			if p, _ := s.r.Peek(2); len(p) > 0 && p[0] == '-' && (len(p) == 1 || p[1] <= ' ') {
				err = s.skipTo("\n")
				b.WriteByte('\n')
				break
			}
			b.WriteByte(c)
		case '/':
			// 999999: "enable the sandbox mode", for the client program.
			if s.peek("*") && (!s.peek("*!") && !s.peek("*M!") || s.peek("*!999999") || s.peek("*M!999999")) {
				_, _ = s.r.Discard(1)
				err = s.skipTo("*/")
				b.WriteByte(' ')
				break
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
		if err != nil && err != io.EOF {
			return "", err
		}
	}
}

func (s *splitter) quoted(b *bytes.Buffer, q byte, escapes bool) error {
	for {
		c, err := s.r.ReadByte()
		if err == io.EOF {
			return errors.New("fișierul SQL e incomplet: se termină în mijlocul unui text")
		}
		if err != nil {
			return err
		}
		b.WriteByte(c)
		if b.Len() > maxStatement {
			return errors.New("o comandă SQL depășește 256 MB")
		}
		if c == q {
			return nil
		}
		if c == '\\' && escapes {
			if c, err = s.r.ReadByte(); err != nil {
				return errors.New("fișierul SQL e incomplet: se termină în mijlocul unui text")
			}
			b.WriteByte(c)
		}
	}
}

var (
	// Collations that only MySQL 8, or only a newer MariaDB, knows.
	newCollRe = regexp.MustCompile(`\b(utf8mb4|utf8mb3|utf8)_(?:[a-z]+_)?(?:0900|uca1400)_[a-z0-9_]+\b`)
	// An account of the old server; without it the object belongs to ours.
	definerRe = regexp.MustCompile("(?i)DEFINER\\s*=\\s*(?:`[^`]*`|[^\\s@`]+)\\s*@\\s*(?:`[^`]*`|[^\\s@`*]+)")
)

func portable(code []byte) (string, bool) {
	coll := bytes.Contains(code, []byte("_0900_")) || bytes.Contains(code, []byte("_uca1400_"))
	def := bytes.Contains(code, []byte("DEFINER"))
	if !coll && !def {
		return "", false
	}
	out := string(code)
	if coll {
		out = newCollRe.ReplaceAllStringFunc(out, func(m string) string {
			cs, _, _ := strings.Cut(m, "_")
			if strings.HasSuffix(m, "_bin") || strings.HasSuffix(m, "_as_cs") {
				return cs + "_bin"
			}
			return cs + "_unicode_520_ci"
		})
	}
	if def {
		out = definerRe.ReplaceAllString(out, "")
	}
	return out, true
}

var (
	versionRe = regexp.MustCompile(`^/\*M?!\d*\s*`)
	// Commands about the server or other databases: the import goes into
	// the site's own database only.
	skipRe = regexp.MustCompile(`(?is)^(USE\s|(CREATE|DROP|ALTER)\s+(DATABASE|SCHEMA)\b|(CREATE|DROP|ALTER)\s+USER\b|GRANT\s|REVOKE\s|FLUSH\s|SET\s+(@@)?GLOBAL\b|SET\s+(@@)?(SESSION\.)?SQL_LOG_BIN\b|SET\s+@MYSQLDUMP_TEMP_LOG_BIN\b|SET\s+@@GLOBAL\.|SET\s+PASSWORD\b)`)
)

func skipped(q string) bool { return skipRe.MatchString(versionRe.ReplaceAllString(q, "")) }

// OpenDump returns the SQL text of a .sql or .sql.gz file.
func OpenDump(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	if p, _ := br.Peek(2); len(p) == 2 && p[0] == 0x1f && p[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("arhivă SQL invalidă: %w", err)
		}
		return gz, nil
	}
	return br, nil
}

var dumpDBRe = regexp.MustCompile("(?m)^-- (?:Host: .*Database: ([^\\s`]+)|(?:Database|Current Database|Bază de date): `([^`]+)`)")

// DumpDatabase is the name of the database a dump was made from, when its
// header says so.
func DumpDatabase(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 8<<10))
	m := dumpDBRe.FindSubmatch(b)
	if m == nil {
		return ""
	}
	return string(m[1]) + string(m[2])
}

// Import runs a MariaDB or MySQL dump on db, after the setup statements in
// the same session, and returns how many statements it ran. The rights of
// db's account are the limit of what a dump can do.
func Import(ctx context.Context, db *sql.DB, r io.Reader, setup ...string) (int, error) {
	conn, err := db.Conn(ctx) // the dump sets session variables
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	for _, q := range append([]string{"SET NAMES utf8mb4"}, setup...) {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			return 0, err
		}
	}
	s, n := newSplitter(r), 0
	for {
		q, err := s.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, fmt.Errorf("citirea fișierului SQL, după comanda %d: %w", n, err)
		}
		if skipped(q) {
			continue
		}
		if _, err := conn.ExecContext(ctx, q); err != nil {
			var me *mysql.MySQLError
			if errors.As(err, &me) && me.Number == 1065 { // only a comment for another version
				continue
			}
			return n, fmt.Errorf("comanda SQL %d (%s): %w", n+1, short(q), err)
		}
		n++
	}
	if n == 0 {
		return 0, errors.New("fișierul SQL e gol")
	}
	return n, nil
}

// short is the start of a statement, without the data in it.
func short(q string) string {
	q = strings.Join(strings.Fields(q[:min(len(q), 200)]), " ")
	if i := strings.IndexAny(q, "('\""); i > 0 {
		q = q[:i]
	}
	return strings.ToValidUTF8(q[:min(len(q), 80)], "")
}
