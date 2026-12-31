// Package files is the web file manager. Every operation goes through an
// os.Root opened at the site directory, so "..", absolute paths and symlinks
// that point outside the site are refused by the kernel-level lookup rules
// Go applies, not by string checks alone.
package files

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const MaxEditSize = 2 << 20 // 2 MiB

var ErrTooLarge = errors.New("fișierul e prea mare pentru editor (max 2 MiB)")

type Entry struct {
	Name    string
	Path    string // relative to the site root, slash-separated
	IsDir   bool
	IsLink  bool
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
}

type FM struct {
	root *os.Root
	// Large lets Extract write this many bytes, in any number of files
	// (0 = MaxExtractBytes and MaxExtractFiles).
	Large int64
}

func Open(dir string) (*FM, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &FM{root: r}, nil
}

func (f *FM) Close() error { return f.root.Close() }

// Clean turns user input into a root-relative path ("." for the root).
func Clean(p string) string {
	p = path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return "."
	}
	return p
}

func (f *FM) List(dir string) ([]Entry, error) {
	dir = Clean(dir)
	d, err := f.root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	infos, err := d.Readdir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(infos))
	for _, fi := range infos {
		e := Entry{
			Name: fi.Name(), Path: Clean(path.Join(dir, fi.Name())),
			IsDir: fi.IsDir(), IsLink: fi.Mode()&fs.ModeSymlink != 0,
			Size: fi.Size(), Mode: fi.Mode().Perm(), ModTime: fi.ModTime(),
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (f *FM) Stat(p string) (fs.FileInfo, error) { return f.root.Stat(Clean(p)) }

func (f *FM) Open(p string) (*os.File, error) { return f.root.Open(Clean(p)) }

func (f *FM) ReadText(p string) (string, error) {
	fi, err := f.root.Stat(Clean(p))
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		return "", errors.New("este un director")
	}
	if fi.Size() > MaxEditSize {
		return "", ErrTooLarge
	}
	b, err := f.root.ReadFile(Clean(p))
	return string(b), err
}

func (f *FM) WriteText(p, content string) error {
	if len(content) > MaxEditSize {
		return ErrTooLarge
	}
	return f.root.WriteFile(Clean(p), []byte(content), 0o664)
}

// Upload writes r to dir/name, refusing names that are not a single element.
func (f *FM) Upload(dir, name string, r io.Reader) error {
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return errors.New("nume de fișier invalid")
	}
	dst, err := f.root.OpenFile(Clean(path.Join(Clean(dir), name)), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o664)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, r); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

// Mkdir creates p; the group comes from the setgid parent directory.
func (f *FM) Mkdir(p string) error { return f.root.MkdirAll(Clean(p), 0o775) }

func (f *FM) Rename(from, to string) error {
	from, to = Clean(from), Clean(to)
	if from == "." || to == "." {
		return errors.New("nu se poate redenumi rădăcina")
	}
	return f.root.Rename(from, to)
}

func (f *FM) Remove(p string) error {
	p = Clean(p)
	if p == "." {
		return errors.New("nu se poate șterge rădăcina site-ului")
	}
	return f.root.RemoveAll(p)
}

// OpenFile opens p with the given flags inside the site.
func (f *FM) OpenFile(p string, flag int, perm fs.FileMode) (*os.File, error) {
	return f.root.OpenFile(Clean(p), flag, perm&0o777)
}

// ReadDir returns the entries of a directory (symlinks are not followed).
func (f *FM) ReadDir(p string) ([]fs.FileInfo, error) {
	d, err := f.root.Open(Clean(p))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdir(-1)
}

// RemoveOne removes a file or an empty directory.
func (f *FM) RemoveOne(p string) error {
	p = Clean(p)
	if p == "." {
		return errors.New("nu se poate șterge rădăcina site-ului")
	}
	return f.root.Remove(p)
}

func (f *FM) Chtimes(p string, atime, mtime time.Time) error {
	return f.root.Chtimes(Clean(p), atime, mtime)
}

// Chmod accepts only permission bits; setuid/setgid/sticky are dropped.
func (f *FM) Chmod(p string, mode fs.FileMode) error {
	return f.root.Chmod(Clean(p), mode&0o777)
}

// MakeDir creates the directory p, writable for the site's group like the
// other site directories; an existing one is left as it is.
func (f *FM) MakeDir(p string) error {
	p = Clean(p)
	if fi, err := f.root.Lstat(p); err == nil {
		if !fi.IsDir() {
			return errors.New(p + " nu e un director")
		}
		return nil
	}
	if err := f.root.Mkdir(p, 0o775); err != nil {
		return err
	}
	d, err := f.root.Open(p)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Chmod(0o775 | fs.ModeSetgid)
}
