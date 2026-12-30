package sqldump

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// pgSplitter cuts a PostgreSQL dump into statements, by the rules of psql.
type pgSplitter struct{ r *bufio.Reader }

func newPGSplitter(r io.Reader) *pgSplitter {
	return &pgSplitter{r: bufio.NewReaderSize(r, 1<<20)}
}

var (
	errPGCut  = errors.New("fișierul SQL e incomplet: se termină în mijlocul unui text")
	errPGMeta = errors.New("fișierul conține comenzi psql (linii cu \\), care nu sunt permise")

	dollarRe   = regexp.MustCompile(`^\$([A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)?\$`)
	copyInRe   = regexp.MustCompile(`(?is)^COPY\s.*\sFROM\s+STDIN\b`)
	routineRe  = regexp.MustCompile(`(?i)^CREATE\s+(OR\s+REPLACE\s+)?(FUNCTION|PROCEDURE)\b`)
	restrictRe = regexp.MustCompile(`^\\(un)?restrict [A-Za-z0-9]+\s*$`)
)

func pgWord(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// until copies up to and including end.
func (s *pgSplitter) until(b *bytes.Buffer, end string, escapes bool) error {
	from := b.Len()
	for {
		c, err := s.r.ReadByte()
		if err == io.EOF {
			return errPGCut
		}
		if err != nil {
			return err
		}
		b.WriteByte(c)
		if b.Len() > maxStatement {
			return errors.New("o comandă SQL depășește 256 MB")
		}
		if escapes && c == '\\' {
			if c, err = s.r.ReadByte(); err != nil {
				return errPGCut
			}
			b.WriteByte(c)
			from = b.Len()
			continue
		}
		if c == end[len(end)-1] && b.Len()-from >= len(end) && bytes.HasSuffix(b.Bytes(), []byte(end)) {
			return nil
		}
	}
}

// comment drops a /* comment */, which may hold others.
func (s *pgSplitter) comment() error {
	_, _ = s.r.Discard(1)
	depth, last := 1, byte(0)
	for depth > 0 {
		c, err := s.r.ReadByte()
		if err != nil {
			return errPGCut
		}
		switch {
		case last == '/' && c == '*':
			depth++
			c = 0
		case last == '*' && c == '/':
			depth--
			c = 0
		}
		last = c
	}
	return nil
}

func (s *pgSplitter) next() (string, error) {
	var b bytes.Buffer
	parens, blocks := 0, 0
	word := 0 // where the current word began
	var routine bool
	endWord := func() {
		w := b.Bytes()[word:]
		if len(w) == 0 {
			return
		}
		if !routine && len(w) <= 9 && b.Len() < 200 {
			routine = routineRe.Match(bytes.TrimSpace(b.Bytes()))
		}
		// The body of a routine in standard SQL: BEGIN ATOMIC ...; END.
		if routine && parens == 0 {
			switch strings.ToUpper(string(w)) {
			case "BEGIN":
				blocks++
			case "CASE":
				if blocks > 0 {
					blocks++
				}
			case "END":
				if blocks > 0 {
					blocks--
				}
			}
		}
	}
	for {
		if b.Len() > maxStatement {
			return "", errors.New("o comandă SQL depășește 256 MB")
		}
		c, err := s.r.ReadByte()
		if err != nil && err != io.EOF {
			return "", err
		}
		if err == io.EOF {
			endWord()
			if q := strings.TrimSpace(b.String()); q != "" {
				return q, nil
			}
			return "", io.EOF
		}
		if pgWord(c) && (c != '$' || b.Len() > word) {
			b.WriteByte(c)
			continue
		}
		endWord()
		prefix := string(b.Bytes()[word:])
		switch c {
		case '\'':
			b.WriteByte(c)
			err = s.until(&b, "'", strings.EqualFold(prefix, "E"))
		case '"':
			b.WriteByte(c)
			err = s.until(&b, `"`, false)
		case '$':
			b.WriteByte(c)
			p, _ := s.r.Peek(64)
			if m := dollarRe.Find(append([]byte{'$'}, p...)); m != nil {
				_, _ = s.r.Discard(len(m) - 1)
				b.Write(m[1:])
				err = s.until(&b, string(m), false)
			}
		case '-':
			if p, _ := s.r.Peek(1); len(p) == 1 && p[0] == '-' {
				_, err = s.r.ReadSlice('\n')
				for err == bufio.ErrBufferFull {
					_, err = s.r.ReadSlice('\n')
				}
				if err == io.EOF {
					err = nil
				}
				c = '\n'
			}
			b.WriteByte(c)
		case '/':
			if p, _ := s.r.Peek(1); len(p) == 1 && p[0] == '*' {
				err, c = s.comment(), ' '
			}
			b.WriteByte(c)
		case '\\':
			line, _ := s.r.ReadString('\n')
			// pg_dump writes these two around its own dumps.
			if strings.TrimSpace(b.String()) != "" || !restrictRe.MatchString("\\"+line) {
				return "", errPGMeta
			}
			b.Reset()
		case '(', '[':
			parens++
			b.WriteByte(c)
		case ')', ']':
			parens--
			b.WriteByte(c)
		case ';':
			if parens > 0 || blocks > 0 {
				b.WriteByte(c)
				break
			}
			if q := strings.TrimSpace(b.String()); q != "" {
				return q, nil
			}
			b.Reset()
			parens, routine = 0, false
		default:
			b.WriteByte(c)
		}
		if err != nil {
			return "", err
		}
		word = b.Len()
	}
}

// copyData reads the lines after COPY ... FROM stdin, up to "\.".
type copyData struct {
	r         *bufio.Reader
	buf       []byte
	lineStart bool
	done      bool
}

func (c *copyData) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		if c.done {
			return 0, io.EOF
		}
		line, err := c.r.ReadSlice('\n')
		if err == io.EOF {
			return 0, errPGCut
		}
		if err != nil && err != bufio.ErrBufferFull {
			return 0, err
		}
		if c.lineStart && strings.TrimRight(string(line[:min(len(line), 4)]), "\r\n") == `\.` {
			c.done = true
			continue
		}
		c.lineStart = err == nil
		c.buf = append(c.buf[:0], line...)
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// ImportPostgres runs a PostgreSQL dump on conn, stopping at the first error.
func ImportPostgres(ctx context.Context, conn *pgconn.PgConn, r io.Reader) error {
	s := newPGSplitter(r)
	for n := 1; ; n++ {
		q, err := s.next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("citirea fișierului SQL, la comanda %d: %w", n, err)
		}
		if copyInRe.MatchString(q) {
			if _, err = s.r.ReadString('\n'); err == nil {
				data := &copyData{r: s.r, lineStart: true}
				if _, err = conn.CopyFrom(ctx, data, q); err == nil && !data.done {
					_, err = io.Copy(io.Discard, data)
				}
			}
		} else {
			_, err = conn.Exec(ctx, q).ReadAll()
		}
		if err != nil {
			return fmt.Errorf("comanda SQL %d (%s): %w", n, short(q), err)
		}
	}
}
