package files

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
	"time"
)

// Upload areas. Nothing may be uploaded into the site root itself: files
// go to tmp/ (kept 72 hours), public_html/ (archives can be unpacked on
// upload), private_html/ (secrets, never served), or the app's own app/ and data/ directories.
var uploadDirs = []string{"tmp", PublicDir, PrivateDir, "app", "data"}

var ErrUploadDir = errors.New("încărcarea e permisă doar în tmp/ (păstrat 72 de ore) în public_html/ sau în private_html/")

// UploadAllowed reports whether files may be uploaded into dir.
func UploadAllowed(dir string) bool {
	dir = Clean(dir)
	top, _, _ := strings.Cut(dir, "/")
	for _, d := range uploadDirs {
		if top == d {
			return true
		}
	}
	return false
}

// StageDir holds uploads while they are scanned, inside tmp/.
const StageDir = "tmp/.uploads"

// Stage writes r to a new file under tmp/.uploads and returns its path.
func (f *FM) Stage(name string, r io.Reader) (string, error) {
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return "", errors.New("nume de fișier invalid")
	}
	if err := f.root.MkdirAll(StageDir, 0o770); err != nil {
		return "", err
	}
	p := path.Join(StageDir, fmt.Sprintf("%d-%s", time.Now().UnixNano(), name))
	dst, err := f.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o660)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(dst, r); err != nil {
		dst.Close()
		f.root.Remove(p)
		return "", err
	}
	return p, dst.Close()
}

// Place moves a staged file to dir/name.
func (f *FM) Place(staged, dir, name string) error {
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return errors.New("nume de fișier invalid")
	}
	if err := f.root.Rename(staged, Clean(path.Join(Clean(dir), name))); err != nil {
		return err
	}
	return f.root.Chmod(Clean(path.Join(Clean(dir), name)), 0o664)
}

// IsArchive reports whether a name looks like an archive Extract handles.
func IsArchive(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{".zip", ".tar", ".tar.gz", ".tgz"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// Limits for unpacking (zip bombs).
const (
	MaxExtractBytes = 10 << 30 // 10 GiB unpacked
	MaxExtractFiles = 200000
)

// Extract unpacks the archive at src (inside the site) into dir. Entries
// are written through the site's os.Root: absolute paths and ".." are
// cleaned to stay under dir, links and devices are skipped, except the links
// of KeptLink.
func (f *FM) Extract(src, dir string) (int, error) {
	dir = Clean(dir)
	in, err := f.root.Open(Clean(src))
	if err != nil {
		return 0, err
	}
	defer in.Close()
	n := strings.ToLower(src)
	switch {
	case strings.HasSuffix(n, ".zip"):
		st, err := in.Stat()
		if err != nil {
			return 0, err
		}
		zr, err := zip.NewReader(in, st.Size())
		if err != nil {
			return 0, fmt.Errorf("arhivă zip invalidă: %w", err)
		}
		return f.extractZip(zr, dir)
	case strings.HasSuffix(n, ".tar.gz"), strings.HasSuffix(n, ".tgz"):
		gz, err := gzip.NewReader(in)
		if err != nil {
			return 0, fmt.Errorf("arhivă gzip invalidă: %w", err)
		}
		defer gz.Close()
		return f.extractTar(tar.NewReader(gz), dir)
	case strings.HasSuffix(n, ".tar"):
		return f.extractTar(tar.NewReader(in), dir)
	}
	return 0, errors.New("format de arhivă necunoscut (zip, tar, tar.gz)")
}

type budget struct{ bytes, files, large int64 }

func (b *budget) take(n int64) error {
	b.files++
	b.bytes += n
	if b.large > 0 {
		if b.bytes > b.large {
			return errors.New("nu e loc pe disc pentru tot ce e în arhivă")
		}
		return nil
	}
	if b.files > MaxExtractFiles || b.bytes > MaxExtractBytes {
		return errors.New("arhiva e prea mare pentru dezarhivare (max 10 GiB / 200000 fișiere)")
	}
	return nil
}

// target maps an entry name to a path under dir ("" = skip).
func target(dir, name string) string {
	c := Clean(name)
	if c == "." {
		return ""
	}
	return Clean(path.Join(dir, c))
}

func (f *FM) writeEntry(p string, mode os.FileMode, r io.Reader, limit int64) error {
	if err := f.root.MkdirAll(path.Dir(p), 0o775); err != nil {
		return err
	}
	perm := os.FileMode(0o664)
	if mode&0o111 != 0 {
		perm = 0o775
	}
	dst, err := f.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	// The header's size can lie: never write more than it promised.
	if _, err := io.Copy(dst, io.LimitReader(r, limit)); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

func (f *FM) extractZip(zr *zip.Reader, dir string) (int, error) {
	b := budget{large: f.Large}
	n := 0
	for _, e := range zr.File {
		p := target(dir, e.Name)
		if p == "" {
			continue
		}
		m := e.Mode()
		switch {
		case m.IsDir():
			if err := f.root.MkdirAll(p, 0o775); err != nil {
				return n, err
			}
			continue
		case !m.IsRegular():
			continue // links, devices
		}
		if e.Flags&1 != 0 {
			return n, errors.New("arhiva are parolă și nu se poate dezarhiva aici")
		}
		if err := b.take(int64(e.UncompressedSize64)); err != nil {
			return n, err
		}
		rc, err := e.Open()
		if err != nil {
			return n, err
		}
		err = f.writeEntry(p, m, rc, int64(e.UncompressedSize64))
		rc.Close()
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (f *FM) extractTar(tr *tar.Reader, dir string) (int, error) {
	b := budget{large: f.Large}
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("arhivă tar invalidă: %w", err)
		}
		p := target(dir, h.Name)
		if p == "" {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := f.root.MkdirAll(p, 0o775); err != nil {
				return n, err
			}
		case tar.TypeReg:
			if err := b.take(h.Size); err != nil {
				return n, err
			}
			if err := f.writeEntry(p, h.FileInfo().Mode(), tr, h.Size); err != nil {
				return n, err
			}
			n++
		case tar.TypeSymlink:
			if !KeptLink(p, h.Linkname) {
				continue
			}
			if err := b.take(0); err != nil {
				return n, err
			}
			if err := f.root.MkdirAll(path.Dir(p), 0o775); err != nil {
				return n, err
			}
			if err := f.root.Symlink(h.Linkname, p); err != nil && !errors.Is(err, os.ErrExist) {
				return n, err
			}
		}
	}
}

// changed is when a file last got its content, name or place. The date of the
// content alone would not do: what comes out of an archive is often years old.
func changed(fi fs.FileInfo) time.Time {
	t := fi.ModTime()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if c := time.Unix(st.Ctim.Unix()); c.After(t) {
			t = c
		}
	}
	return t
}

// CleanTmp removes files that have been in tmp/ unchanged for maxAge, and the
// directories that became empty (tmp/ itself stays).
func (f *FM) CleanTmp(maxAge time.Duration, now time.Time) (int, error) {
	removed := 0
	old := func(t time.Time) bool { return now.Sub(t) > maxAge }
	var walk func(dir string) (empty bool, err error)
	walk = func(dir string) (bool, error) {
		entries, err := f.ReadDir(dir)
		if err != nil {
			return false, err
		}
		left := len(entries)
		for _, e := range entries {
			p := path.Join(dir, e.Name())
			c := changed(e)
			if e.IsDir() {
				// Renamed after its last change: it was moved here whole, and
				// what is in it came with it, its dates untouched.
				if !old(c) && c.Sub(e.ModTime()) > time.Second {
					continue
				}
				empty, err := walk(p)
				if err != nil {
					return false, err
				}
				if empty && old(c) && f.root.Remove(p) == nil {
					left--
				}
				continue
			}
			if old(c) && f.root.Remove(p) == nil {
				removed++
				left--
			}
		}
		return left == 0, nil
	}
	if _, err := f.root.Stat("tmp"); err != nil {
		return 0, nil
	}
	_, err := walk("tmp")
	return removed, err
}
