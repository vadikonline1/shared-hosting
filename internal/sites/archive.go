package sites

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// ArchiveFiles makes the archive dst/name of files and directories of a site.
// name gets the format's extension (.zip, or .tar.gz with gz) if it has none.
// Nothing from private_html goes in an archive in public_html, where visitors
// could download it: leftOut is how many secrets are missing because of that.
func (m *Manager) ArchiveFiles(ctx context.Context, siteID int64, paths []string, dst, name string, gz bool) (out string, leftOut int, err error) {
	site, unlock, err := m.lockFiles(siteID)
	if err != nil {
		return "", 0, err
	}
	defer unlock()
	if len(paths) == 0 {
		return "", 0, errors.New("alege ce arhivezi")
	}
	ext := ".zip"
	if gz {
		ext = ".tar.gz"
	}
	name = strings.TrimSpace(name)
	if !strings.HasSuffix(strings.ToLower(name), ext) {
		name += ext
	}
	if name == ext || strings.ContainsAny(name, "/\\") || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
		return "", 0, errors.New("nume de arhivă invalid")
	}
	dst = files.Clean(dst)
	if !MoveAllowed(dst) {
		return "", 0, fmt.Errorf("nu se poate arhiva în %s: alege un director din public_html/, private_html/ sau tmp/", dst)
	}
	root := m.OLS.SiteRoot(site.Domain)
	fm, err := files.Open(root)
	if err != nil {
		return "", 0, err
	}
	defer fm.Close()
	taken, err := dirNames(fm, dst)
	if err != nil {
		return "", 0, err
	}
	if taken[name] {
		return "", 0, existErr("arhivat", dst, []string{name})
	}
	public := inside(dst, files.PublicDir)
	var from []string
	names := map[string]bool{}
	for _, p := range paths {
		p = files.Clean(p)
		switch {
		case p == ".":
			return "", 0, errors.New("selectează ce arhivezi din site")
		case public && inside(p, files.PrivateDir):
			return "", 0, fmt.Errorf("%s e privat: arhiva lui nu poate sta în public_html/, de unde o poate descărca oricine", p)
		case slices.Contains(from, p):
			continue
		case names[path.Base(p)]:
			return "", 0, fmt.Errorf("două elemente au numele %s", path.Base(p))
		}
		names[path.Base(p)] = true
		from = append(from, p)
	}

	stage := fmt.Sprintf("tmp/%s%d", copyPrefix, time.Now().UnixNano())
	defer func() { _ = fm.Remove(stage) }()
	a := files.Archiver{Gzip: gz, Secrets: !public, Skip: stage, Max: int64(backup.FreeSpace(root) / 10 * 9)}
	err = m.WithAccess(site, func() error {
		if err := fm.Remove(stage); err != nil { // of the first try
			return err
		}
		if err := fm.Mkdir(stage); err != nil {
			return err
		}
		return a.Write(ctx, fm, stage+"/a", from)
	})
	if err != nil {
		return "", 0, fmt.Errorf("nu am arhivat nimic: %w", err)
	}
	out = dst + "/" + name
	if _, err := fm.Lstat(out); err == nil {
		return "", 0, existErr("arhivat", dst, []string{name})
	}
	if err := m.WithAccess(site, func() error { return fm.Rename(stage+"/a", out) }); err != nil {
		return "", 0, fmt.Errorf("nu am arhivat nimic: %w", err)
	}
	return out, a.LeftOut, nil
}

// unpacked is one file or directory of an unpacked archive on its way to dst.
type unpacked struct {
	src, dst string
	replace  bool // dst exists
}

// unpackPlan pairs what is in src with its place in dst. Directories that
// exist on both sides are joined.
func unpackPlan(fm *files.FM, src, dst string, top bool) (plan []unpacked, err error) {
	look := fm.Lstat
	if top { // the chosen directory itself may be a link
		look = fm.Stat
	}
	at, err := look(dst)
	if errors.Is(err, fs.ErrNotExist) {
		return []unpacked{{src: src, dst: dst}}, nil
	}
	if err != nil {
		return nil, err
	}
	fi, err := fm.Lstat(src)
	if err != nil {
		return nil, err
	}
	switch {
	case fi.IsDir() && at.IsDir():
		ents, err := fm.ReadDir(src)
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			p, err := unpackPlan(fm, src+"/"+e.Name(), dst+"/"+e.Name(), false)
			if err != nil {
				return nil, err
			}
			plan = append(plan, p...)
		}
		return plan, nil
	case fi.IsDir():
		return nil, fmt.Errorf("%s există deja și nu e un director, iar în arhivă este", dst)
	case at.IsDir():
		return nil, fmt.Errorf("%s e un director, iar în arhivă e un fișier", dst)
	}
	return []unpacked{{src, dst, true}}, nil
}

// UnpackFile unpacks an archive of a site into the directory dst, which is
// made if it is missing: everything or nothing. Files that exist are replaced
// only with replace.
func (m *Manager) UnpackFile(ctx context.Context, siteID int64, archive, dst string, replace bool) (n int, err error) {
	site, unlock, err := m.lockFiles(siteID)
	if err != nil {
		return 0, err
	}
	defer unlock()
	archive, dst = files.Clean(archive), files.Clean(dst)
	if !MoveAllowed(dst) {
		return 0, fmt.Errorf("nu se poate dezarhiva în %s: alege un director din public_html/, private_html/ sau tmp/", dst)
	}
	root := m.OLS.SiteRoot(site.Domain)
	fm, err := files.Open(root)
	if err != nil {
		return 0, err
	}
	defer fm.Close()
	if fi, err := fm.Stat(archive); err != nil {
		return 0, err
	} else if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("%s nu e o arhivă", archive)
	}
	// Less room than an archive may take: not more than there is.
	if free := int64(backup.FreeSpace(root) / 10 * 9); free > 0 && free < files.MaxExtractBytes {
		fm.Large = free
	}
	stage := fmt.Sprintf("tmp/%s%d", copyPrefix, time.Now().UnixNano())
	defer func() { _ = m.WithAccess(site, func() error { return fm.Remove(stage) }) }()
	err = m.WithAccess(site, func() error {
		if err := fm.Remove(stage); err != nil { // of the first try
			return err
		}
		if err := fm.Mkdir(stage + "/old"); err != nil {
			return err
		}
		if err := fm.MakeDir(stage + "/new"); err != nil {
			return err
		}
		var err error
		n, err = fm.Extract(archive, stage+"/new")
		return err
	})
	if err == nil && n == 0 {
		err = errors.New("arhiva nu are niciun fișier")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return 0, fmt.Errorf("nu am dezarhivat nimic: %w", err)
	}

	mu, _ := sweepLocks.LoadOrStore(siteID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	plan, err := unpackPlan(fm, stage+"/new", dst, true)
	if err != nil {
		return 0, fmt.Errorf("nu am dezarhivat nimic: %w", err)
	}
	if !replace {
		var exist []string
		for _, u := range plan {
			if u.replace {
				exist = append(exist, strings.TrimPrefix(u.dst, dst+"/"))
			}
		}
		if len(exist) > 0 {
			return 0, fmt.Errorf("%w. Bifează „Înlocuiește” dacă le vrei pe cele din arhivă", existErr("dezarhivat", dst, exist))
		}
	}
	return n, m.placeUnpacked(site, fm, stage, dst, plan)
}

func (m *Manager) placeUnpacked(site *store.Site, fm *files.FM, stage, dst string, plan []unpacked) (err error) {
	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		err = fmt.Errorf("nu am dezarhivat nimic: %w", err)
		for _, f := range slices.Backward(undo) {
			err = errors.Join(err, f())
		}
	}()
	rename := func(a, b string) error {
		if err := m.WithAccess(site, func() error { return fm.Rename(a, b) }); err != nil {
			return err
		}
		undo = append(undo, func() error { return fm.Rename(b, a) })
		return nil
	}
	if err := m.WithAccess(site, func() error { return fm.Mkdir(path.Dir(dst)) }); err != nil {
		return err
	}
	for i, u := range plan {
		if u.replace {
			if err := rename(u.dst, fmt.Sprintf("%s/old/%d", stage, i)); err != nil {
				return err
			}
		}
		if err := rename(u.src, u.dst); err != nil {
			return err
		}
	}
	return nil
}
