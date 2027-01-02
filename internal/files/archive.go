package files

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Archiver writes files of the site into an archive.
type Archiver struct {
	Gzip    bool   // .tar.gz instead of .zip
	Secrets bool   // the files of moved secrets go in; otherwise they are left out
	Skip    string // a directory left out: where the archive is being written
	Max     int64  // the archive may not be larger (0 = no limit)

	LeftOut int // how many secrets were left out
}

var errArchiveSpace = errors.New("nu e loc pe disc pentru arhivă")

type capped struct {
	w    io.Writer
	left int64
}

func (c *capped) Write(b []byte) (int, error) {
	if c.left -= int64(len(b)); c.left < 0 {
		return 0, errArchiveSpace
	}
	return c.w.Write(b)
}

// archive is what zip and tar have in common.
type archive interface {
	// add writes one entry. body is nil for a directory; target is where a
	// link leads.
	add(name string, fi fs.FileInfo, target string, body io.Reader) error
	io.Closer
}

// Write makes the archive dst, a new file, of paths, each under its own name.
func (a *Archiver) Write(ctx context.Context, f *FM, dst string, paths []string) (err error) {
	a.LeftOut = 0
	out, err := f.root.OpenFile(Clean(dst), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o664)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	var w io.Writer = out
	if a.Max > 0 {
		w = &capped{out, a.Max}
	}
	var ar archive
	if a.Gzip {
		gz := gzip.NewWriter(w)
		ar = &tarArchive{tar.NewWriter(gz), gz}
	} else {
		ar = zipArchive{zip.NewWriter(w)}
	}
	for _, p := range paths {
		p = Clean(p)
		fi, err := f.Lstat(p)
		if err == nil {
			err = a.walk(ctx, f, ar, p, path.Base(p), fi)
		}
		if err != nil {
			return err
		}
	}
	return ar.Close()
}

func (a *Archiver) walk(ctx context.Context, f *FM, ar archive, p, name string, fi fs.FileInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch {
	case a.Skip != "" && p == a.Skip:
		return nil
	case fi.IsDir():
		if err := ar.add(name+"/", fi, "", nil); err != nil {
			return err
		}
		ents, err := f.ReadDir(p)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if err := a.walk(ctx, f, ar, path.Join(p, e.Name()), name+"/"+e.Name(), e); err != nil {
				return err
			}
		}
		return nil
	case fi.Mode()&fs.ModeSymlink != 0:
		if rel, ok := strings.CutPrefix(p, PublicDir+"/"); ok && f.MovedLink(rel) {
			if !a.Secrets {
				a.LeftOut++
				return nil
			}
			p = path.Join(MovedDir, rel)
			if _, err := f.Lstat(p); err != nil {
				return nil // the file is gone
			}
			break
		}
		t, err := f.root.Readlink(p)
		if err != nil {
			return err
		}
		return ar.add(name, fi, t, strings.NewReader(t))
	case !fi.Mode().IsRegular():
		return nil
	}
	in, err := f.root.OpenFile(p, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err = in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return err
	}
	if err := ar.add(name, fi, "", io.LimitReader(in, fi.Size())); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	return nil
}

type zipArchive struct{ *zip.Writer }

func (z zipArchive) add(name string, fi fs.FileInfo, _ string, body io.Reader) error {
	h, err := zip.FileInfoHeader(fi)
	if err != nil {
		return err
	}
	h.Name = name
	if body != nil {
		h.Method = zip.Deflate
	}
	w, err := z.CreateHeader(h)
	if err == nil && body != nil {
		_, err = io.Copy(w, body)
	}
	return err
}

type tarArchive struct {
	*tar.Writer
	gz *gzip.Writer
}

func (t *tarArchive) add(name string, fi fs.FileInfo, target string, body io.Reader) error {
	h, err := tar.FileInfoHeader(fi, target)
	if err != nil {
		return err
	}
	// The users of this server mean nothing elsewhere.
	h.Name, h.Uid, h.Gid, h.Uname, h.Gname = name, 0, 0, "", ""
	if err := t.WriteHeader(h); err != nil || h.Typeflag != tar.TypeReg {
		return err
	}
	n, err := io.Copy(t, body)
	if err == nil && n < h.Size {
		err = errors.New("s-a schimbat în timpul arhivării: încearcă din nou")
	}
	return err
}

func (t *tarArchive) Close() error { return errors.Join(t.Writer.Close(), t.gz.Close()) }
