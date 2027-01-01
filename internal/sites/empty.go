package sites

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Emptying a domain deletes the files in its directory and the databases it
// uses. The domain itself, its settings and the site's other domains stay.

// configFiles are where the usual applications keep their database's name,
// relative to the served directory.
var configFiles = []string{
	"wp-config.php", ".env", ".env.local", "config.php", "configuration.php", "settings.php", "LocalSettings.php",
	"db.php", "database.php", "connect.php", "conn.php",
	"config/database.php", "config/db.php", "config/config.php", "config/settings.inc.php",
	"includes/config.php", "includes/db.php", "inc/config.php", "inc/db.php",
	"admin/config.php", "app/etc/env.php", "app/config/parameters.php", "app/config/parameters.yml",
	"application/config/database.php", "sites/default/settings.php", "core/config/config.inc.php",
}

// mentions reports whether text has name as a whole identifier.
func mentions(text, name string) bool {
	word := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for i := 0; name != ""; {
		j := strings.Index(text[i:], name)
		if j < 0 {
			return false
		}
		i += j
		end := i + len(name)
		if (i == 0 || !word(text[i-1])) && (end == len(text) || !word(text[end])) {
			return true
		}
		i = end
	}
	return false
}

// DatabaseHosts says which of the site's domains use each of its databases,
// by database id: the recorded one, or those whose configuration files name
// the database. A database of a site with a single domain is that domain's.
func (m *Manager) DatabaseHosts(site *store.Site, dbs []store.Database) map[int64][]string {
	out := map[int64][]string{}
	if len(dbs) == 0 {
		return out
	}
	hosts, err := m.Store.SiteHosts(site.ID)
	if err != nil {
		return out
	}
	dirs := map[string]string{site.Domain: site.DocRoot()}
	names := []string{site.Domain}
	for _, h := range hosts {
		dirs[h.Host] = h.DocRoot()
		names = append(names, h.Host)
	}
	texts := map[string][]string{}
	if len(names) > 1 {
		fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
		if err != nil {
			return out
		}
		defer fm.Close()
		for _, n := range names {
			for _, f := range configFiles {
				if t, err := fm.ReadText(dirs[n] + "/" + f); err == nil {
					texts[n] = append(texts[n], t)
				}
			}
		}
	}
	for _, d := range dbs {
		for _, n := range names {
			if len(names) == 1 || d.Host == n ||
				slices.ContainsFunc(texts[n], func(t string) bool { return mentions(t, d.Name) }) {
				out[d.ID] = append(out[d.ID], n)
			}
		}
	}
	return out
}

// EmptyDB is a database offered when a domain is emptied.
type EmptyDB struct {
	store.Database
	On     bool   // only this domain uses it
	Shared string // the other domains that use it
}

// EmptyHost is a domain that can be emptied.
type EmptyHost struct {
	HostInfo
	DBs []EmptyDB
	Git bool // a Git deploy writes in its directory
}

// canEmpty: the files of an application (Node.js, Python...) are not in the
// directory of the site's own domain.
func canEmpty(site *store.Site, hostID int64) bool {
	return hostID != 0 || site.Kind == "php" || site.Kind == "static"
}

// EmptyHosts lists the domains of a site that can be emptied, each with the
// databases that go with it. Those of another domain are left out.
func (m *Manager) EmptyHosts(site *store.Site) []EmptyHost {
	dbs, err := m.Store.Databases(site.ID)
	if err != nil {
		return nil
	}
	used := m.DatabaseHosts(site, dbs)
	git, _ := m.Store.SiteGit(site.ID)
	var out []EmptyHost
	for _, h := range m.Hosts(site) {
		if !canEmpty(site, h.ID) {
			continue
		}
		e := EmptyHost{HostInfo: h, DBs: emptyDBs(dbs, used, h.Host)}
		e.Git = git != nil && (git.Target == h.Dir || strings.HasPrefix(git.Target, h.Dir+"/"))
		out = append(out, e)
	}
	return out
}

func emptyDBs(dbs []store.Database, used map[int64][]string, host string) []EmptyDB {
	var out []EmptyDB
	for _, d := range dbs {
		by := used[d.ID]
		if len(by) > 0 && !slices.Contains(by, host) {
			continue
		}
		others := slices.DeleteFunc(slices.Clone(by), func(n string) bool { return n == host })
		out = append(out, EmptyDB{Database: d, On: len(by) == 1, Shared: strings.Join(others, ", ")})
	}
	return out
}

// Emptied is what EmptyHost deleted.
type Emptied struct {
	Host string
	DBs  []string
}

// EmptyHost deletes the files of one domain (hostID 0 = the site's own) and
// the given databases, then puts the welcome page back. The files are first
// moved aside, and come back if no database could be deleted.
func (m *Manager) EmptyHost(ctx context.Context, siteID, hostID int64, dbIDs []int64) (done Emptied, err error) {
	// The same lock as a Git deploy and an import.
	gmu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !gmu.(*sync.Mutex).TryLock() {
		return done, errors.New("un import sau un deploy din Git rulează acum: încearcă după ce se termină")
	}
	defer gmu.(*sync.Mutex).Unlock()
	smu, _ := sweepLocks.LoadOrStore(siteID, &sync.Mutex{})
	smu.(*sync.Mutex).Lock()
	defer smu.(*sync.Mutex).Unlock()

	site, err := m.Store.Site(siteID)
	if err != nil {
		return done, err
	}
	if site.CMSStatus == "installing" {
		return done, errors.New("WordPress se instalează acum: încearcă după ce se termină")
	}
	if !canEmpty(site, hostID) {
		return done, fmt.Errorf("%s e servit de aplicație, ale cărei fișiere nu sunt în %s", site.Domain, site.DocRoot())
	}
	if d, err := m.Store.DomainDocker(siteID, hostID); err == nil && d.Mode != ModeWebsite {
		return done, errors.New("aici rulează un proiect Docker: treci întâi domeniul pe „Website” (secțiunea Docker)")
	}
	hosts, err := m.Store.SiteHosts(siteID)
	if err != nil {
		return done, err
	}
	host, dir := site.Domain, site.DocRoot()
	if hostID != 0 {
		i := slices.IndexFunc(hosts, func(h store.SiteHost) bool { return h.ID == hostID })
		if i < 0 {
			return done, store.ErrNotFound
		}
		host, dir = hosts[i].Host, hosts[i].DocRoot()
	}
	done.Host = host

	all, err := m.Store.Databases(siteID)
	if err != nil {
		return done, err
	}
	offered := emptyDBs(all, m.DatabaseHosts(site, all), host)
	var dbs []store.Database
	for _, id := range dbIDs {
		i := slices.IndexFunc(offered, func(d EmptyDB) bool { return d.ID == id })
		if i < 0 {
			return done, fmt.Errorf("o bază de date aleasă nu mai există sau e a altui domeniu: reîncarcă pagina")
		}
		if !slices.ContainsFunc(dbs, func(d store.Database) bool { return d.ID == id }) {
			dbs = append(dbs, offered[i].Database)
		}
	}

	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return done, err
	}
	defer fm.Close()
	m.openPrivate(site) // files that PHP made for itself only
	// A site from before public_html/<domain> has the other domains'
	// directories among its files.
	keep := map[string]bool{}
	if dir == files.PublicDir {
		for _, h := range hosts {
			keep[h.Host] = true
		}
	}

	if err := fm.MakeDir(dir); err != nil {
		return done, err
	}
	ents, err := fm.ReadDir(dir)
	if err != nil {
		return done, err
	}
	stage := fmt.Sprintf("tmp/%s%d", emptiedPrefix, time.Now().UnixNano())
	if err := fm.Mkdir(stage); err != nil {
		return done, err
	}
	var moved []string
	putBack := func(err error) error {
		for _, n := range moved {
			err = errors.Join(err, fm.Rename(stage+"/"+n, dir+"/"+n))
		}
		_ = fm.RemoveOne(stage)
		return err
	}
	for _, e := range ents {
		if keep[e.Name()] {
			continue
		}
		if err := fm.Rename(dir+"/"+e.Name(), stage+"/"+e.Name()); err != nil {
			return done, putBack(fmt.Errorf("nu am șters nimic: %s/%s: %w", dir, e.Name(), err))
		}
		moved = append(moved, e.Name())
	}

	var problems []error
	for _, d := range dbs {
		if err := m.DeleteDatabase(ctx, siteID, d.ID); err != nil {
			problems = append(problems, fmt.Errorf("baza %s: %w", d.Name, err))
			continue
		}
		done.DBs = append(done.DBs, d.Name)
	}
	if len(problems) > 0 && len(done.DBs) == 0 {
		return done, putBack(fmt.Errorf("nu am șters nimic: %w", errors.Join(problems...)))
	}

	// From here on there is no way back.
	problems = append(problems, fm.Remove(stage), m.forgetSecrets(site, fm, dir, keep), fm.WriteText(dir+"/index.html", welcomePage(host)))
	problems = append(problems, m.setWebDir(site, hostID, "")) // Laravel's public/ is gone
	problems = append(problems, m.dropWPCron(siteID, dir), m.Store.DropSettings(wpInfoKey(siteID, host)))
	if hostID == 0 && site.CMS != "" {
		problems = append(problems, m.Store.SetSiteCMS(siteID, "", ""))
	}
	if !site.Suspended && site.Kind == "php" { // PHP keeps the old code in memory
		problems = append(problems, m.Store.BumpSiteRestart(siteID))
	}
	problems = append(problems, m.Apply())
	m.purgeLogged(site)
	if err := errors.Join(problems...); err != nil {
		return done, fmt.Errorf("%s a fost golit, dar: %w", host, err)
	}
	return done, nil
}

// emptiedPrefix starts the names of the directories in tmp/ that hold the
// files EmptyHost is deleting.
const emptiedPrefix = "golire-"

// cleanEmptied deletes what an EmptyHost could not: nothing uses it anymore.
func (m *Manager) cleanEmptied(site *store.Site, fm *files.FM) {
	ents, _ := fm.ReadDir("tmp")
	opened := false
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), emptiedPrefix) || time.Since(e.ModTime()) < time.Hour {
			continue
		}
		if !opened {
			m.openPrivate(site)
			opened = true
		}
		if err := fm.Remove("tmp/" + e.Name()); err != nil {
			log.Printf("%s: tmp/%s: %v", site.Domain, e.Name(), err)
		}
	}
}

// forgetSecrets deletes what was moved to private_html from a served
// directory, except from the kept names in it, with the panel's records.
func (m *Manager) forgetSecrets(site *store.Site, fm *files.FM, dir string, keep map[string]bool) error {
	prefix, _ := inPublic(dir)
	list, err := m.Store.SiteSecrets(site.ID)
	if err != nil {
		return err
	}
	var errs []error
	for _, x := range list {
		rel, ok := strings.CutPrefix(x.Path, prefix)
		first, _, _ := strings.Cut(rel, "/")
		if !ok || keep[first] {
			continue
		}
		if !x.Public {
			if err := fm.Remove(files.MovedDir + "/" + x.Path); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if err := m.Store.DeleteSiteSecret(site.ID, x.Path); err != nil {
			errs = append(errs, err)
		}
	}
	if prefix != "" {
		if err := fm.Remove(files.MovedDir + "/" + strings.TrimSuffix(prefix, "/")); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		log.Printf("%s: fișiere secrete: %v", site.Domain, err)
		return err
	}
	return nil
}
