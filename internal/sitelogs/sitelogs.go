// Package sitelogs reads and rotates the logs in a site's logs/ directory.
//
// The site can write there, so everything goes through os.Root (a link out of
// the site is refused), only regular files are opened, and a FIFO put in place
// of a log does not block. Nothing here reads a whole log in memory.
package sitelogs

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// tailMax is the most read from the end of a file for the page.
	tailMax = 512 << 10
	// lineMax is the most shown of one line.
	lineMax = 2000
	// settle: the web server may still write in a file that was just renamed.
	settle = 5 * time.Minute
	// unpackMax is the most sent from one archive.
	unpackMax = 1 << 30

	tmpPrefix = ".hpanel-rotate-"
	dayFormat = "2006_01_02"
)

var (
	liveRe = regexp.MustCompile(`^(?:(?:[A-Za-z0-9._-]+-)?(?:access|error)|cron)\.log$`)
	// The names OpenLiteSpeed gives: access.log.2026_12_31, then .01, .02...
	archiveRe = regexp.MustCompile(`^(.+\.log)\.(\d{4}_\d{2}_\d{2})(?:\.(\d{1,6}))?(\.gz)?$`)
)

// File is a log or an archive of one.
type File struct {
	Name string
	Base string // the log it belongs to (= Name for a live one)
	Day  string // "2026-12-31", archives only
	Size int64
	Mod  time.Time
	Gz   bool
	seq  string
}

// Plain is what a download is called: access-2026_12_31.01.log, which opens
// as a text file on any computer.
func (f File) Plain() string {
	when := strings.TrimPrefix(strings.TrimSuffix(f.Name, ".gz"), f.Base)
	return strings.TrimSuffix(f.Base, ".log") + strings.Replace(when, ".", "-", 1) + ".log"
}

func parse(name string) (f File, archive, ok bool) {
	if liveRe.MatchString(name) {
		return File{Name: name, Base: name}, false, true
	}
	m := archiveRe.FindStringSubmatch(name)
	if m == nil || !liveRe.MatchString(m[1]) {
		return f, false, false
	}
	return File{Name: name, Base: m[1], Day: strings.ReplaceAll(m[2], "_", "-"), Gz: m[4] != "", seq: fmt.Sprintf("%06s", m[3])}, true, true
}

// Dir is the logs/ directory of a site.
type Dir struct{ root *os.Root }

func Open(siteRoot string) (*Dir, error) {
	r, err := os.OpenRoot(siteRoot)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	l, err := r.OpenRoot("logs")
	if err != nil {
		return nil, err
	}
	return &Dir{l}, nil
}

func (d *Dir) Close() error { return d.root.Close() }

func (d *Dir) open(name string) (*os.File, fs.FileInfo, error) {
	return openRegular(func() (*os.File, error) { return d.root.OpenFile(name, os.O_RDONLY|openFlags, 0) })
}

func openRegular(open func() (*os.File, error)) (*os.File, fs.FileInfo, error) {
	f, err := open()
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New("nu e un fișier obișnuit")
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// List returns the logs and their archives, newest archive first.
func (d *Dir) List() (live, archives []File, err error) {
	h, err := d.root.Open(".")
	if err != nil {
		return nil, nil, err
	}
	defer h.Close()
	infos, err := h.Readdir(-1)
	if err != nil {
		return nil, nil, err
	}
	for _, fi := range infos {
		f, old, ok := parse(fi.Name())
		if !ok || !fi.Mode().IsRegular() {
			continue
		}
		f.Size, f.Mod = fi.Size(), fi.ModTime()
		if old {
			archives = append(archives, f)
		} else {
			live = append(live, f)
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i].Name < live[j].Name })
	sort.Slice(archives, func(i, j int) bool {
		a, b := archives[i], archives[j]
		if a.Day != b.Day {
			return a.Day > b.Day
		}
		if a.seq != b.seq {
			return a.seq > b.seq
		}
		return a.Name < b.Name
	})
	return live, archives, nil
}

// Chunk is what a page shows of a log, or what was added since it asked last.
type Chunk struct {
	Text  string `json:"text,omitempty"`
	Pos   string `json:"pos"`             // to be given back for the next lines
	Reset bool   `json:"reset,omitempty"` // Text replaces what is shown
	Size  int64  `json:"-"`
}

// Follow returns the lines added to a log after pos. For an empty pos, and
// when the log can't be continued from there (rotated, emptied, grown too
// much, or pos is inside a line), it returns the last n lines instead.
//
// Right after a rotation the log is short, so the rest of them comes from the
// newest archive (kept uncompressed).
func (d *Dir) Follow(base, pos string, n int) Chunk {
	f, fi, err := d.open(base)
	c, out, more := follow(f, fi, err, pos, n)
	if more {
		_, archives, _ := d.List()
		for _, a := range archives {
			if a.Base != base {
				continue
			}
			if f, fi, err := d.open(a.Name); err == nil {
				if !a.Gz {
					out = append(lastLines(f, 0, fi.Size(), n-len(out)), out...)
				}
				f.Close()
			}
			break
		}
	}
	c.Text = strings.Join(out, "\n")
	return c
}

// FollowFile is Follow for a log outside the site's directory.
func FollowFile(path, pos string, n int) Chunk {
	f, fi, err := openRegular(func() (*os.File, error) { return os.OpenFile(path, os.O_RDONLY|openFlags, 0) })
	c, out, _ := follow(f, fi, err, pos, n)
	c.Text = strings.Join(out, "\n")
	return c
}

// follow reads an opened log and closes it. more: fewer than the last n lines
// were found.
func follow(f *os.File, fi fs.FileInfo, err error, pos string, n int) (c Chunk, out []string, more bool) {
	var id uint64
	if err == nil {
		defer f.Close()
		id, c.Size = fileID(fi), fi.Size()
	}
	c.Pos = fmt.Sprintf("%d-%d", id, c.Size)
	if pos == c.Pos {
		return c, nil, false
	}
	var oldID uint64
	var off int64
	if k, _ := fmt.Sscanf(pos, "%d-%d", &oldID, &off); k == 2 && err == nil && oldID == id &&
		off >= 0 && off < c.Size && c.Size-off <= tailMax && lineStart(f, off) {
		return c, lastLines(f, off, c.Size, n), false
	}
	c.Reset = true
	if err == nil {
		out = lastLines(f, 0, c.Size, n)
	}
	return c, out, len(out) < n
}

func lineStart(r io.ReaderAt, off int64) bool {
	var b [1]byte
	if off == 0 {
		return true
	}
	_, err := r.ReadAt(b[:], off-1)
	return err == nil && b[0] == '\n'
}

// lastLines returns the last n lines between from, which starts a line, and
// size.
func lastLines(r io.ReaderAt, from, size int64, n int) []string {
	off := max(size-tailMax, from)
	b := make([]byte, size-off)
	k, err := r.ReadAt(b, off)
	if err != nil && err != io.EOF {
		return nil
	}
	b = b[:k]
	if off > from { // starts in the middle of a line
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return Clip(string(b), n)
}

// Clip returns the last n lines of s, each cut to what a page can show.
func Clip(s string, n int) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" || n <= 0 {
		return nil
	}
	l := strings.Split(s, "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	for i, x := range l {
		if len(x) > lineMax {
			l[i] = strings.ToValidUTF8(x[:lineMax], "") + "…"
		}
	}
	return l
}

// Get opens a log or an archive for download, unpacked. size is -1 when it is
// not known beforehand.
func (d *Dir) Get(name string) (r io.ReadCloser, size int64, plain string, err error) {
	p, _, ok := parse(name)
	if !ok {
		return nil, 0, "", fs.ErrNotExist
	}
	f, fi, err := d.open(name)
	if err != nil {
		return nil, 0, "", err
	}
	if !p.Gz {
		// The log grows meanwhile: send what is there now.
		return body{io.LimitReader(f, fi.Size()), f}, fi.Size(), p.Plain(), nil
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, 0, "", err
	}
	return body{io.LimitReader(z, unpackMax), f}, -1, p.Plain(), nil
}

type body struct {
	io.Reader
	io.Closer
}

// Policy says when a log is rotated and how long archives stay.
type Policy struct {
	MaxSize  int64         // rotate above this
	Keep     time.Duration // archives older than this are deleted
	MaxTotal int64         // all archives of a site; the oldest go first
}

// Rotate starts a new file for the logs that are too big (all non-empty ones
// when daily), then compresses and deletes archives. The web server notices
// by itself that its log was renamed and opens a new one.
func (d *Dir) Rotate(p Policy, daily bool, now time.Time) error {
	live, _, err := d.List()
	if err != nil {
		return err
	}
	var errs []error
	day := now
	if daily { // just after midnight: the lines are from yesterday
		day = now.AddDate(0, 0, -1)
	}
	for _, f := range live {
		if f.Size == 0 || !daily && f.Size <= p.MaxSize {
			continue
		}
		errs = append(errs, d.rename(f.Name, day))
	}
	_, old, err := d.List()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	newest := map[string]bool{}
	var total int64
	for _, f := range old {
		first := !newest[f.Base]
		newest[f.Base] = true
		if now.Sub(f.Mod) > p.Keep {
			errs = append(errs, d.root.Remove(f.Name))
			continue
		}
		if !first && !f.Gz && now.Sub(f.Mod) > settle {
			n, err := d.compress(f)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f.Name, err))
			} else {
				f.Name, f.Size = f.Name+".gz", n
			}
		}
		if total += f.Size; total > p.MaxTotal && !first {
			total -= f.Size
			errs = append(errs, d.root.Remove(f.Name))
		}
	}
	return errors.Join(errs...)
}

// rename moves a log to the next free archive name of that day.
func (d *Dir) rename(name string, day time.Time) error {
	to := name + "." + day.Format(dayFormat)
	for i := 1; ; i++ {
		if !d.exists(to) && !d.exists(to+".gz") {
			return d.root.Rename(name, to)
		}
		if i > 99999 {
			return fmt.Errorf("%s: prea multe arhive într-o zi", name)
		}
		to = fmt.Sprintf("%s.%s.%02d", name, day.Format(dayFormat), i)
	}
}

func (d *Dir) exists(name string) bool {
	_, err := d.root.Lstat(name)
	return err == nil
}

func (d *Dir) compress(a File) (int64, error) {
	in, fi, err := d.open(a.Name)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	tmp := tmpPrefix + a.Name
	_ = d.root.Remove(tmp) // left by an interrupted run
	out, err := d.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o664)
	if err != nil {
		return 0, err
	}
	z, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	_, err = io.Copy(z, in)
	if e := z.Close(); err == nil {
		err = e
	}
	st, e := out.Stat()
	if err == nil {
		err = e
	}
	if e := out.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = d.root.Chtimes(tmp, fi.ModTime(), fi.ModTime()) // its age counts
	}
	if err == nil {
		err = d.root.Rename(tmp, a.Name+".gz")
	}
	if err != nil {
		_ = d.root.Remove(tmp)
		return 0, err
	}
	return st.Size(), d.root.Remove(a.Name)
}

// RotateIfBig is for the program that writes the log itself (cron).
func RotateIfBig(siteRoot, name string, limit int64, now time.Time) error {
	d, err := Open(siteRoot)
	if err != nil {
		return err
	}
	defer d.Close()
	if fi, err := d.root.Lstat(name); err != nil || fi.Size() <= limit {
		return nil
	}
	return d.rename(name, now)
}

// OpenWithOld reads a log together with its older copy (<path>.1).
func OpenWithOld(path string) (io.ReadCloser, error) {
	open := func(p string) (*os.File, fs.FileInfo, error) {
		return openRegular(func() (*os.File, error) { return os.OpenFile(p, os.O_RDONLY|openFlags, 0) })
	}
	cur, fi, err := open(path)
	if err != nil {
		return nil, err
	}
	now := io.LimitReader(cur, fi.Size())
	old, _, err := open(path + ".1")
	if err != nil {
		return body{now, cur}, nil
	}
	return body{io.MultiReader(old, now), both{old, cur}}, nil
}

type both [2]*os.File

func (b both) Close() error { return errors.Join(b[0].Close(), b[1].Close()) }
