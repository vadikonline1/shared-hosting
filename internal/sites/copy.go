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

// lockFiles is taken by what changes many files of a site: no import or Git
// deploy may run meanwhile.
func (m *Manager) lockFiles(siteID int64) (*store.Site, func(), error) {
	mu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return nil, nil, errors.New("un import, o copiere sau un deploy din Git rulează acum: încearcă după ce se termină")
	}
	unlock := mu.(*sync.Mutex).Unlock
	site, err := m.Store.Site(siteID)
	if err == nil && site.CMSStatus == "installing" {
		err = errors.New("WordPress se instalează acum: încearcă după ce se termină")
	}
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return site, unlock, nil
}

// existErr names what is already in the directory dst. done is what was not
// done because of it.
func existErr(done, dst string, names []string) error {
	more := ""
	if len(names) > 5 {
		more = fmt.Sprintf(" și încă %d", len(names)-5)
		names = names[:5]
	}
	return fmt.Errorf("nu am %s nimic, în %s există deja: %s%s", done, dst, strings.Join(names, ", "), more)
}

// dirNames returns what is in a directory that files are moved or copied to.
func dirNames(fm *files.FM, dst string) (map[string]bool, error) {
	if fi, err := fm.Stat(dst); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("directorul %s nu există", dst)
	}
	ents, err := fm.ReadDir(dst)
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	for _, e := range ents {
		taken[e.Name()] = true
	}
	return taken, nil
}

// copyName is the name of a copy next to the original: "a-copie.txt". The
// extension stays, or PHP code would be shown instead of run.
func copyName(name string, dir bool, taken map[string]bool) string {
	stem, ext := name, ""
	switch {
	case dir:
	case strings.HasPrefix(name, "."):
		stem, ext = name+".", ""
	default:
		ext = path.Ext(name)
		stem = strings.TrimSuffix(name, ext)
		if in := path.Ext(stem); slices.Contains([]string{".tar", ".sql"}, in) { // .tar.gz
			stem, ext = strings.TrimSuffix(stem, in), in+ext
		}
	}
	if !strings.HasSuffix(stem, ".") {
		stem += "-"
	}
	out := stem + "copie" + ext
	for i := 2; taken[out]; i++ {
		out = fmt.Sprintf("%scopie-%d%s", stem, i, ext)
	}
	return out
}

// copyPrefix starts the names of the directories in tmp/ where copies and
// archives are made. One left by a restart is deleted with the rest of tmp/, after 72 hours.
const copyPrefix = "copiere-"

// CopyFiles copies files and directories of a site into the directory dst,
// all of them or none, and nothing is overwritten. In the directory they are
// already in, the copies get another name. The copies are made in tmp/ and
// appear in dst when they are complete.
func (m *Manager) CopyFiles(ctx context.Context, siteID int64, paths []string, dst string) (n int, err error) {
	site, unlock, err := m.lockFiles(siteID)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if len(paths) == 0 {
		return 0, errors.New("alege ce copiezi")
	}
	dst = files.Clean(dst)
	if !MoveAllowed(dst) {
		return 0, fmt.Errorf("nu se poate copia în %s: alege un director din public_html/, private_html/ sau tmp/", dst)
	}
	root := m.OLS.SiteRoot(site.Domain)
	fm, err := files.Open(root)
	if err != nil {
		return 0, err
	}
	defer fm.Close()
	taken, err := dirNames(fm, dst)
	if err != nil {
		return 0, err
	}
	var from, to, exist []string
	for _, p := range paths {
		p = files.Clean(p)
		if slices.Contains(from, p) {
			continue
		}
		fi, err := fm.Lstat(p)
		if err != nil {
			return 0, err
		}
		name := path.Base(p)
		switch {
		case !strings.Contains(p, "/"):
			return 0, fmt.Errorf("%s e un director principal al site-ului și nu se copiază: selectează ce e în el", p)
		case fi.IsDir() && inside(dst, p):
			return 0, fmt.Errorf("%s nu se poate copia în el însuși", p)
		case path.Dir(p) == dst:
			rel, public := strings.CutPrefix(p, files.PublicDir+"/")
			if public && (fm.MovedLink(rel) || fm.HasSecret(p)) { // under another name it might not be known as one
				return 0, fmt.Errorf("%s e un fișier secret: copiază-l în alt director", p)
			}
			name = copyName(name, fi.IsDir(), taken)
		case taken[name]:
			exist = append(exist, name)
		}
		taken[name] = true
		from, to = append(from, p), append(to, dst+"/"+name)
	}
	if len(exist) > 0 {
		return 0, existErr("copiat", dst, exist)
	}

	stage := fmt.Sprintf("tmp/%s%d", copyPrefix, time.Now().UnixNano())
	defer func() {
		if _, serr := fm.Lstat(stage); serr == nil {
			_ = fm.Remove(stage)
		}
	}()
	var secrets []files.CopiedSecret
	err = m.WithAccess(site, func() error {
		var size int64
		for _, p := range from {
			n, err := fm.Size(ctx, p)
			if err != nil {
				return err
			}
			size += n
		}
		if free := int64(backup.FreeSpace(root) / 10 * 9); free > 0 && size > free {
			return errors.New("nu e loc pe disc pentru copie")
		}
		if err := fm.Remove(stage); err != nil { // of the first try
			return err
		}
		if err := fm.Mkdir(stage); err != nil {
			return err
		}
		var err error
		secrets, err = fm.Copy(ctx, stage, from, to)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("nu am copiat nimic: %w", err)
	}
	if err := m.placeCopies(site, fm, stage, to, secrets); err != nil {
		return 0, err
	}
	return len(to), nil
}

// placeCopies moves the finished copies from stage to their places, with the
// secrets that the panel keeps for them.
func (m *Manager) placeCopies(site *store.Site, fm *files.FM, stage string, to []string, secrets []files.CopiedSecret) (err error) {
	mu, _ := sweepLocks.LoadOrStore(site.ID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	known, err := m.Store.SiteSecrets(site.ID)
	if err != nil {
		return err
	}
	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		err = fmt.Errorf("nu am copiat nimic: %w", err)
		for _, f := range slices.Backward(undo) {
			err = errors.Join(err, f())
		}
	}()
	for _, x := range secrets {
		file := files.MovedDir + "/" + x.To
		if _, serr := fm.Lstat(file); serr == nil {
			return fmt.Errorf("există deja %s", file)
		}
		if err := fm.Mkdir(path.Dir(file)); err != nil {
			return err
		}
		if err := fm.CopyFile(files.MovedDir+"/"+x.From, file); err != nil {
			return fmt.Errorf("fișierul secret %s: %w", x.From, err)
		}
		undo = append(undo, func() error { return fm.Remove(file) })
		rec := store.SiteSecret{SiteID: site.ID, Path: x.To, Reason: "copia unui fișier secret", At: time.Now()}
		if i := slices.IndexFunc(known, func(k store.SiteSecret) bool { return k.Path == x.From }); i >= 0 {
			rec.Reason = known[i].Reason
		}
		if err := m.Store.SaveSiteSecret(rec); err != nil {
			return err
		}
		undo = append(undo, func() error { return m.Store.DeleteSiteSecret(site.ID, x.To) })
	}
	if len(secrets) > 0 && m.SiteUsers == nil {
		if err := m.Apply(); err != nil { // refuse the new links by path
			return err
		}
	}
	for i, p := range to {
		staged := fmt.Sprintf("%s/%d", stage, i)
		if _, serr := fm.Lstat(staged); errors.Is(serr, fs.ErrNotExist) {
			continue // a pipe, or a link to a secret that is gone
		}
		if _, serr := fm.Lstat(p); serr == nil {
			return fmt.Errorf("există deja %s", p)
		}
		if err := m.WithAccess(site, func() error { return fm.Rename(staged, p) }); err != nil {
			return err
		}
		undo = append(undo, func() error { return fm.Rename(p, staged) })
	}
	return nil
}

// DeleteFiles deletes files and directories of a site, all of them or none.
// secrets is how many secrets that the panel took out of them stay in
// private_html.
func (m *Manager) DeleteFiles(siteID int64, paths []string) (n, secrets int, err error) {
	site, unlock, err := m.lockFiles(siteID)
	if err != nil {
		return 0, 0, err
	}
	defer unlock()
	mu, _ := sweepLocks.LoadOrStore(siteID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	if len(paths) == 0 {
		return 0, 0, errors.New("alege ce ștergi")
	}
	roots := m.DocRoots(site)
	var from []string
	for _, p := range paths {
		p = files.Clean(p)
		switch {
		case !strings.Contains(p, "/"):
			return 0, 0, fmt.Errorf("nu am șters nimic: %s e un director principal al site-ului", p)
		case p == files.MovedDir:
			return 0, 0, fmt.Errorf("nu am șters nimic: %s ține fișierele secrete ale site-ului", p)
		case slices.ContainsFunc(roots, func(r string) bool { return inside(r, p) }):
			return 0, 0, fmt.Errorf("nu am șters nimic: %s e folderul unui domeniu al site-ului (domeniile se șterg din tab-ul Domenii)", p)
		}
		if !slices.Contains(from, p) {
			from = append(from, p)
		}
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return 0, 0, err
	}
	defer fm.Close()
	known, err := m.Store.SiteSecrets(siteID)
	if err != nil {
		return 0, 0, err
	}

	// First aside, from where they can still come back.
	stage := fmt.Sprintf("tmp/%s%d", emptiedPrefix, time.Now().UnixNano())
	if err := fm.Mkdir(stage); err != nil {
		return 0, 0, err
	}
	for i, p := range from {
		err := m.WithAccess(site, func() error { return fm.Rename(p, fmt.Sprintf("%s/%d", stage, i)) })
		if err == nil {
			continue
		}
		err = fmt.Errorf("nu am șters nimic: %s: %w", p, err)
		for j, q := range from[:i] {
			err = errors.Join(err, fm.Rename(fmt.Sprintf("%s/%d", stage, j), q))
		}
		_ = fm.RemoveOne(stage)
		return 0, 0, err
	}
	for _, x := range known {
		if !x.Public && slices.ContainsFunc(from, func(p string) bool { return inside(files.PublicDir+"/"+x.Path, p) }) {
			secrets++
		}
	}
	if err := m.WithAccess(site, func() error { return fm.Remove(stage) }); err != nil {
		return 0, 0, fmt.Errorf("fișierele au fost scoase din site, dar o parte ocupă încă loc în %s: %w", stage, err)
	}
	return len(from), secrets, nil
}
