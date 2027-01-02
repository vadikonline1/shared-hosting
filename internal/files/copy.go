package files

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// CopiedSecret is a moved secret met while copying.
type CopiedSecret struct {
	From string // relative to PublicDir
	To   string // where the copy goes, relative to PublicDir
}

// Lstat is Stat without following a link at p itself.
func (f *FM) Lstat(p string) (fs.FileInfo, error) { return f.root.Lstat(Clean(p)) }

// Size adds up the files in p; links are not followed.
func (f *FM) Size(ctx context.Context, p string) (int64, error) {
	fi, err := f.Lstat(p)
	if err != nil {
		return 0, err
	}
	if !fi.IsDir() {
		return fi.Size(), nil
	}
	return f.dirSize(ctx, Clean(p))
}

func (f *FM) dirSize(ctx context.Context, dir string) (sum int64, err error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ents, err := f.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, e := range ents {
		n := e.Size()
		if e.IsDir() {
			if n, err = f.dirSize(ctx, path.Join(dir, e.Name())); err != nil {
				return 0, err
			}
		}
		sum += n
	}
	return sum, nil
}

// Copy copies from[i] to the new path stage/<i>, from where the caller moves
// it to to[i]. Links go on leading where they led, or to the copy of what was
// copied with them. A moved secret is copied itself when its copy goes out of
// PublicDir; otherwise its copy is a link too, and the file, which the caller
// copies, is returned. Devices, sockets and pipes are left out.
func (f *FM) Copy(ctx context.Context, stage string, from, to []string) ([]CopiedSecret, error) {
	c := copier{f: f, ctx: ctx, from: from, to: to}
	for i := range from {
		fi, err := f.Lstat(from[i])
		if err != nil {
			return nil, err
		}
		if err := c.copy(from[i], path.Join(stage, strconv.Itoa(i)), to[i], fi); err != nil {
			return nil, err
		}
	}
	return c.secrets, nil
}

type copier struct {
	f        *FM
	ctx      context.Context
	from, to []string
	secrets  []CopiedSecret
}

// copy copies src to dst, which will be at final in the end.
func (c *copier) copy(src, dst, final string, fi fs.FileInfo) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	switch {
	case fi.IsDir():
		if err := c.f.MakeDir(dst); err != nil {
			return err
		}
		ents, err := c.f.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if err := c.copy(path.Join(src, e.Name()), path.Join(dst, e.Name()), path.Join(final, e.Name()), e); err != nil {
				return err
			}
		}
		return nil
	case fi.Mode().IsRegular():
		return c.f.CopyFile(src, dst)
	case fi.Mode()&fs.ModeSymlink != 0:
		return c.link(src, dst, final)
	}
	return nil
}

func (c *copier) link(src, dst, final string) error {
	if rel, ok := strings.CutPrefix(src, PublicDir+"/"); ok && c.f.MovedLink(rel) {
		secret := path.Join(MovedDir, rel)
		if _, err := c.f.Lstat(secret); err != nil {
			return nil // the file is gone: the link leads nowhere
		}
		now, public := strings.CutPrefix(final, PublicDir+"/")
		if !public {
			return c.f.CopyFile(secret, dst)
		}
		c.secrets = append(c.secrets, CopiedSecret{From: rel, To: now})
		return c.f.root.Symlink(LinkTarget(now), dst)
	}
	t, err := c.f.root.Readlink(src)
	if err != nil {
		return err
	}
	site := c.f.root.Name()
	if !path.IsAbs(t) {
		t = path.Join(site, path.Dir(src), t)
	}
	rel, err := filepath.Rel(site, t)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return c.f.root.Symlink(t, dst) // out of the site
	}
	for i, p := range c.from {
		if rel == p || strings.HasPrefix(rel, p+"/") {
			rel = c.to[i] + strings.TrimPrefix(rel, p)
			break
		}
	}
	if rel, err = filepath.Rel(path.Dir(final), rel); err != nil {
		return err
	}
	return c.f.root.Symlink(rel, dst)
}

// CopyFile copies a regular file to the new path dst, with its date. Like an
// uploaded file, the copy can be changed by the site and by the panel.
func (f *FM) CopyFile(src, dst string) (err error) {
	in, err := f.root.OpenFile(Clean(src), os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return err
	}
	perm := fs.FileMode(0o664)
	if fi.Mode()&0o111 != 0 {
		perm = 0o775
	}
	dst = Clean(dst)
	out, err := f.root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	// Not more than it had: a log may grow as fast as it is copied.
	_, err = io.Copy(out, io.LimitReader(in, fi.Size()))
	if err == nil && !strings.HasPrefix(dst, PrivateDir+"/") {
		err = out.Chmod(perm)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = f.root.Remove(dst)
		return err
	}
	return f.root.Chtimes(dst, fi.ModTime(), fi.ModTime())
}
