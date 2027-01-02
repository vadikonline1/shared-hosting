package outmail

import (
	"bytes"
	"io"
	"mime"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Kinds of lines in Exim's main log that matter for the mail journal.
const (
	EvMeta    = "meta"    // "hpanel-out": written by our ACLs for every message sent from here
	EvIn      = "in"      // "<=": message accepted
	EvSent    = "sent"    // "=>", "->"
	EvFailed  = "failed"  // "**"
	EvDefer   = "defer"   // "=="
	EvRemoved = "removed" // deleted from the queue
	EvDone    = "done"    // "Completed"
	EvLimit   = "limit"   // a mailbox was refused: over its hourly limit
	EvNoAuth  = "noauth"  // "hpanel-noauth": local mail without a login, refused
)

// LogEvent is one line of the log.
type LogEvent struct {
	Kind string
	ID   string // Exim message id ("" for EvLimit, maybe for EvNoAuth)
	At   time.Time

	// EvMeta (Site, NRcpt and User also for EvNoAuth)
	Site, Hold, HFrom, Script, Cwd string
	NRcpt                          int
	Score                          *float64
	Trans                          bool

	// EvIn (Auth also for EvLimit)
	Sender  string // "" for a bounce
	User    string // Linux user that called sendmail
	Auth    string // authenticated mailbox
	Subject string
	Size    int64
	To      []string

	// EvSent, EvFailed, EvDefer
	Rcpt, Detail string
}

var (
	logTimeRe = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?( [+-]\d{4})? (\[\d+\] )?`)
	replyRe   = regexp.MustCompile(`(?:^|: )([45]\d\d[ -].*)$`)
	uidPrefix = regexp.MustCompile(`^\d+:`)
)

// ParseLog reads a line of Exim's main log; ok is false for lines the
// journal does not use.
func ParseLog(line string) (ev LogEvent, ok bool) {
	pre := logTimeRe.FindString(line)
	if pre == "" {
		return ev, false
	}
	at, err := time.ParseInLocation("2006-01-02 15:04:05", line[:19], time.Local)
	if err != nil {
		return ev, false
	}
	ev.At = at
	t := line[len(pre):]
	id, rest, _ := strings.Cut(t, " ")
	if !ValidID(id) {
		if id == "hpanel-noauth" {
			ev.parseNoAuth(rest)
			return ev, true
		}
		if head, _, ok := strings.Cut(t, " rejected RCPT "); ok && strings.HasSuffix(t, ": hpanel-limit") {
			ev.Kind, ev.Auth = EvLimit, authID(strings.Fields(head))
			return ev, ev.Auth != ""
		}
		return ev, false
	}
	ev.ID = id
	kind, rest, _ := strings.Cut(rest, " ")
	switch kind {
	case "hpanel-out":
		ev.Kind = EvMeta
		ev.parseMeta(rest)
	case "hpanel-noauth":
		ev.parseNoAuth(rest)
	case "<=":
		ev.Kind = EvIn
		ev.parseIn(rest)
	case "=>", "->", ">>":
		ev.Kind = EvSent
		ev.Rcpt, rest = rcptOf(rest)
		if i := strings.LastIndex(rest, ` C="`); i >= 0 {
			ev.Detail = unescape(strings.TrimSuffix(rest[i+4:], `"`))
		}
	case "**", "==":
		ev.Kind = EvFailed
		if kind == "==" {
			ev.Kind = EvDefer
		}
		ev.Rcpt, rest = rcptOf(rest)
		if _, d, ok := strings.Cut(rest, ": "); ok {
			rest = d
		}
		if m := replyRe.FindStringSubmatch(rest); m != nil {
			rest = m[1]
		}
		ev.Detail = unescape(strings.TrimSpace(rest))
	case "Completed":
		ev.Kind = EvDone
	case "removed", "cancelled":
		if !strings.HasPrefix(rest, "by ") {
			return ev, false
		}
		ev.Kind = EvRemoved
	default:
		return ev, false
	}
	if len(ev.Detail) > 500 {
		ev.Detail = strings.ToValidUTF8(ev.Detail[:500], "")
	}
	return ev, true
}

func (ev *LogEvent) parseNoAuth(s string) {
	ev.parseMeta(s)
	ev.Kind = EvNoAuth
	ev.NRcpt = max(ev.NRcpt, 1)
}

func (ev *LogEvent) parseMeta(s string) {
	for _, f := range strings.Fields(s) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "site":
			ev.Site = v
		case "user":
			ev.User = v
		case "n":
			ev.NRcpt, _ = strconv.Atoi(v)
		case "score":
			if x, err := strconv.ParseFloat(v, 64); err == nil {
				ev.Score = &x
			}
		case "class":
			ev.Trans = v == "trans"
		case "hold":
			ev.Hold = strings.ReplaceAll(unescape(v), "_", " ")
		case "hfrom":
			ev.HFrom = v
		case "script":
			ev.Script = uidPrefix.ReplaceAllString(v, "") // "1001:form.php"
		case "cwd":
			ev.Cwd = v
		}
	}
}

// parseIn reads `sender U=… P=… A=… S=123 id=… T="subject" for a@b c@d`. The
// subject and the message id are the sender's text: quotes in the subject
// are escaped, and the other fields are read only from before S=.
func (ev *LogEvent) parseIn(s string) {
	head, tail, _ := strings.Cut(s, " S=")
	f := strings.Fields(head)
	if len(f) == 0 {
		return
	}
	if f[0] != "<>" {
		ev.Sender = strings.ToLower(f[0])
	}
	ev.Auth = authID(f)
	for _, x := range f[1:] {
		if u, ok := strings.CutPrefix(x, "U="); ok {
			ev.User = u
		}
	}
	size, _, _ := strings.Cut(tail, " ")
	ev.Size, _ = strconv.ParseInt(size, 10, 64)
	if i := strings.LastIndex(tail, ` T="`); i >= 0 {
		q := tail[i+4:]
		end := 0
		for end < len(q) && q[end] != '"' {
			if q[end] == '\\' {
				end++
			}
			end++
		}
		end = min(end, len(q))
		ev.Subject, tail = decodeSubject(unescape(q[:end])), q[end:]
	}
	if i := strings.LastIndex(tail, " for "); i >= 0 {
		for _, a := range strings.Fields(tail[i+5:]) {
			if strings.Contains(a, "@") {
				ev.To = append(ev.To, strings.ToLower(a))
			}
		}
	}
}

// authID finds the mailbox in "A=dovecot_plain:user@domain": the last one,
// since the sender's address may come before it.
func authID(fields []string) string {
	for i := len(fields) - 1; i >= 0; i-- {
		if a, ok := strings.CutPrefix(fields[i], "A="); ok {
			mech, id, _ := strings.Cut(a, ":")
			if mech == "hp_panel" {
				return "" // the panel itself, not a mailbox
			}
			return strings.ToLower(id)
		}
	}
	return ""
}

// rcptOf splits "addr <original> F=<…> R=… rest" into the address the
// message was sent to (before aliases) and the rest.
func rcptOf(s string) (addr, rest string) {
	end := len(s)
	for _, sep := range []string{" F=<", " R=", ": "} {
		if i := strings.Index(s, sep); i >= 0 && i < end {
			end = i
		}
	}
	p := s[:end]
	addr, _, _ = strings.Cut(p, " ")
	if i := strings.LastIndex(p, "<"); i >= 0 && strings.Contains(p[i:], "@") {
		addr = strings.Trim(p[i:], "<>")
	}
	return strings.ToLower(strings.TrimSuffix(addr, ":")), s[end:]
}

// unescape undoes Exim's string_printing: \", \\, \n and \303 (octal).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b = append(b, s[i])
			continue
		}
		if i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b = append(b, byte(n))
				i += 3
				continue
			}
		}
		i++
		switch s[i] {
		case 'n', 'r', 't':
			b = append(b, ' ')
		default:
			b = append(b, s[i])
		}
	}
	return clean(string(b))
}

// clean drops control characters and broken UTF-8.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// decodeSubject decodes =?UTF-8?B?…?= when Exim left it as it was.
func decodeSubject(s string) string {
	if strings.Contains(s, "=?") {
		if d, err := new(mime.WordDecoder).DecodeHeader(s); err == nil {
			s = clean(d)
		}
	}
	if len(s) > 500 {
		s = strings.ToValidUTF8(s[:500], "")
	}
	return s
}

// LogPos is how far the log was read; it survives a restart of the panel.
type LogPos struct {
	Inode uint64
	Off   int64
}

// LogReader follows Exim's main log from a saved position, through log
// rotation: the rest of a rotated file is read before the new one.
type LogReader struct {
	Path string
	Pos  LogPos
	f    *os.File
}

const logChunk = 256 << 10

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

func (r *LogReader) open() error {
	paths := []string{r.Path}
	if r.Pos.Inode != 0 {
		more, _ := filepath.Glob(r.Path + "?*")
		paths = append(paths, more...)
	}
	for _, p := range paths {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if r.Pos.Inode == 0 || inode(fi) == r.Pos.Inode {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			if r.Pos.Inode == 0 {
				r.Pos = LogPos{Inode: inode(fi)}
			}
			r.f = f
			return nil
		}
	}
	if r.Pos.Inode != 0 { // the file read before is gone
		r.Pos = LogPos{}
		return r.open()
	}
	return os.ErrNotExist
}

// Next returns the new complete lines (at most one chunk) and moves Pos
// after them. more says that there is probably more to read right away.
func (r *LogReader) Next() (lines []string, more bool, err error) {
	if r.f == nil {
		if err := r.open(); err != nil {
			return nil, false, err
		}
	}
	if fi, err := r.f.Stat(); err == nil && fi.Size() < r.Pos.Off {
		r.Pos.Off = 0 // truncated
	}
	buf := make([]byte, logChunk)
	n, err := r.f.ReadAt(buf, r.Pos.Off)
	if err != nil && err != io.EOF {
		r.Close()
		return nil, false, err
	}
	buf = buf[:n]
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		if n == logChunk { // not a log line: skip it
			r.Pos.Off += int64(n)
			return nil, true, nil
		}
		// Nothing new: has the log been rotated?
		if fi, err := os.Lstat(r.Path); err == nil && fi.Mode().IsRegular() && inode(fi) != r.Pos.Inode {
			r.Close()
			r.Pos = LogPos{Inode: inode(fi)}
			return nil, true, nil
		}
		return nil, false, nil
	}
	r.Pos.Off += int64(end + 1)
	return strings.Split(string(buf[:end]), "\n"), n == logChunk, nil
}

func (r *LogReader) Close() {
	if r.f != nil {
		r.f.Close()
		r.f = nil
	}
}
