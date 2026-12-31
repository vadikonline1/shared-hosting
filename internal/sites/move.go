package sites

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// WithAccess runs a change of a site's files. When the panel may not make it,
// because of the modes the site's programs chose, it gets access and tries
// once more.
func (m *Manager) WithAccess(site *store.Site, change func() error) error {
	err := change()
	if errors.Is(err, fs.ErrPermission) && m.SiteUsers != nil {
		m.openPrivate(site)
		err = change()
	}
	return err
}

// inside reports whether p is dir or something in it.
func inside(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// MoveAllowed reports whether files may be moved into dir.
func MoveAllowed(dir string) bool {
	return files.UploadAllowed(dir) && !inside(files.Clean(dir), files.MovedDir)
}

// MoveFiles moves files and directories of a site into the directory dst, all
// of them or none, and nothing is overwritten. The secrets that the panel
// took out of them follow. note is what the user should check afterwards.
func (m *Manager) MoveFiles(siteID int64, paths []string, dst string) (n int, note string, err error) {
	gmu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !gmu.(*sync.Mutex).TryLock() {
		return 0, "", errors.New("un import sau un deploy din Git rulează acum: încearcă după ce se termină")
	}
	defer gmu.(*sync.Mutex).Unlock()
	smu, _ := sweepLocks.LoadOrStore(siteID, &sync.Mutex{})
	smu.(*sync.Mutex).Lock()
	defer smu.(*sync.Mutex).Unlock()

	site, err := m.Store.Site(siteID)
	if err != nil {
		return 0, "", err
	}
	if site.CMSStatus == "installing" {
		return 0, "", errors.New("WordPress se instalează acum: încearcă după ce se termină")
	}
	if len(paths) == 0 {
		return 0, "", errors.New("alege ce muți")
	}
	dst = files.Clean(dst)
	if !MoveAllowed(dst) {
		return 0, "", fmt.Errorf("nu se poate muta în %s: alege un director din public_html/, private_html/ sau tmp/", dst)
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return 0, "", err
	}
	defer fm.Close()
	if fi, err := fm.Stat(dst); err != nil || !fi.IsDir() {
		return 0, "", fmt.Errorf("directorul %s nu există", dst)
	}
	ents, err := fm.ReadDir(dst)
	if err != nil {
		return 0, "", err
	}
	taken := map[string]bool{}
	for _, e := range ents {
		taken[e.Name()] = true
	}
	roots := m.DocRoots(site)
	var from, exist []string
	for _, p := range paths {
		p = files.Clean(p)
		switch {
		case !strings.Contains(p, "/"):
			return 0, "", fmt.Errorf("%s e un director principal al site-ului și nu se mută", p)
		case inside(p, files.MovedDir):
			return 0, "", fmt.Errorf("%s ține fișierele secrete ale site-ului: mută-le din locul lor din public_html/", files.MovedDir)
		case inside(dst, p):
			return 0, "", fmt.Errorf("%s nu se poate muta în el însuși", p)
		case slices.ContainsFunc(roots, func(r string) bool { return inside(r, p) }):
			return 0, "", fmt.Errorf("%s e folderul unui domeniu al site-ului: selectează ce e în el", p)
		case taken[path.Base(p)]:
			exist = append(exist, path.Base(p))
		}
		taken[path.Base(p)] = true
		from = append(from, p)
	}
	if len(exist) > 0 {
		more := ""
		if len(exist) > 5 {
			more = fmt.Sprintf(" și încă %d", len(exist)-5)
			exist = exist[:5]
		}
		return 0, "", fmt.Errorf("nu am mutat nimic, în %s există deja: %s%s", dst, strings.Join(exist, ", "), more)
	}
	secrets, err := m.Store.SiteSecrets(siteID)
	if err != nil {
		return 0, "", err
	}

	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		n = 0
		for _, f := range slices.Backward(undo) {
			err = errors.Join(err, f())
		}
	}()
	rename := func(a, b string) error {
		if err := m.WithAccess(site, func() error { return fm.Rename(a, b) }); err != nil {
			return fmt.Errorf("nu am mutat nimic: %s: %w", a, err)
		}
		undo = append(undo, func() error { return fm.Rename(b, a) })
		return nil
	}
	var forget, links []string
	var save []store.SiteSecret
	for _, p := range from {
		to := dst + "/" + path.Base(p)
		if err = rename(p, to); err != nil {
			return 0, "", err
		}
		n++
		for _, x := range secrets {
			old := files.PublicDir + "/" + x.Path
			if !inside(old, p) {
				continue
			}
			now := to + strings.TrimPrefix(old, p)
			rel, public := strings.CutPrefix(now, files.PublicDir+"/")
			forget = append(forget, x.Path)
			if public {
				y := x
				y.Path = rel
				save = append(save, y)
			}
			if x.Public {
				continue
			}
			if !public { // out of what is served: the file itself goes there
				if err = m.unlinkSecret(fm, x.Path, now, &undo, &links); err != nil {
					return 0, "", err
				}
				continue
			}
			if _, serr := fm.Stat(files.MovedDir + "/" + rel); serr == nil {
				err = fmt.Errorf("nu am mutat nimic: există deja %s/%s", files.MovedDir, rel)
				return 0, "", err
			}
			undo = append(undo, func() error { return fm.RebaseSecret(rel, x.Path, rel) })
			if err = fm.RebaseSecret(x.Path, rel, rel); err != nil {
				err = fmt.Errorf("fișierul secret %s: %w", x.Path, err)
				return 0, "", err
			}
		}
	}
	// The files are in place. A record that fails now is found again by the
	// next search for secrets.
	undo = nil
	for _, l := range links {
		_ = fm.RemoveOne(l)
	}
	for _, p := range forget {
		err = errors.Join(err, m.Store.DeleteSiteSecret(siteID, p))
	}
	for _, x := range save {
		err = errors.Join(err, m.Store.SaveSiteSecret(x))
	}
	if err != nil {
		return 0, "", err
	}
	hosts, _ := m.Store.SiteHosts(siteID)
	served := []string{site.WebRoot()}
	for _, h := range hosts {
		served = append(served, h.WebRoot())
	}
	for _, r := range served {
		if slices.ContainsFunc(from, func(p string) bool { return inside(r, p) }) {
			note = "Domeniul servea fișiere din " + r + ": apasă „Configurează” în pagina Laravel pentru noul loc"
		}
	}
	return n, note, nil
}

// unlinkSecret puts a secret's file at now, where its link was moved to. The
// link waits next to it, in links, until everything is moved.
func (m *Manager) unlinkSecret(fm *files.FM, rel, now string, undo *[]func() error, links *[]string) error {
	src := files.MovedDir + "/" + rel
	if _, err := fm.Stat(src); err != nil {
		return nil // the file is gone: only the link was moved
	}
	aside := now + ".hpanel-link"
	if err := fm.Rename(now, aside); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("fișierul secret %s: %w", rel, err)
		}
		return nil // the link was deleted: the file stays in private_html
	}
	*undo = append(*undo, func() error { return fm.Rename(aside, now) })
	if err := fm.Rename(src, now); err != nil {
		return fmt.Errorf("fișierul secret %s: %w", rel, err)
	}
	*undo = append(*undo, func() error { return fm.Rename(now, src) })
	*links = append(*links, aside)
	return nil
}
