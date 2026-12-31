package sites

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/sqldump"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/wpimport"
)

// Import of a WordPress site from another panel's backup (FastPanel: one
// archive with the files, one with the SQL dump). Everything is prepared
// next to the live site, in tmp/ and in a new database; the live files are
// replaced last, after the new wp-config.php proved that it connects.

// WPImport is the state of a site's last import, kept as a setting.
type WPImport struct {
	Domain  string    `json:"domain"`
	App     string    `json:"app,omitempty"`      // "" = WordPress, or Laravel
	Host    string    `json:"host,omitempty"`     // the domain it goes to: the site's own or another of its hosts
	NewHost bool      `json:"new_host,omitempty"` // a subdomain made by this import
	Running bool      `json:"running"`
	Step    string    `json:"step"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended"`
	Error   string    `json:"error,omitempty"`

	Archive  string   `json:"archive"`
	Dump     string   `json:"dump"`
	Source   string   `json:"source,omitempty"` // directory in the archive
	OldHost  string   `json:"old_host,omitempty"`
	Files    int      `json:"files,omitempty"`
	DB       string   `json:"db,omitempty"`
	Tables   int      `json:"tables,omitempty"`
	Replaced int      `json:"replaced,omitempty"`
	Previous string   `json:"previous,omitempty"` // archive of the replaced files
	Config   string   `json:"config,omitempty"`   // path of wp-config.php
	Checked  string   `json:"checked,omitempty"`  // the page that answered
	Warnings []string `json:"warnings,omitempty"`
}

// Name is what the backup held.
func (w *WPImport) Name() string {
	if w.App == "" {
		return "WordPress"
	}
	return w.App
}

// OK reports whether the import finished well.
func (w *WPImport) OK() bool { return !w.Running && w.Error == "" }

const wpKeepPrevious = 3 // archives of replaced sites

var wpImports sync.Map // site id -> true while an import runs

func wpImportKey(id int64) string { return fmt.Sprintf("wpimport:%d", id) }

// WPImportOn reports whether the site can take a WordPress backup.
func (m *Manager) WPImportOn(site *store.Site) bool { return m.SiteDB != nil && site.Kind == "php" }

// WPImport returns the last import of a site, or nil.
func (m *Manager) WPImport(site *store.Site) *WPImport {
	var w WPImport
	if json.Unmarshal([]byte(m.Store.Setting(wpImportKey(site.ID))), &w) != nil || w.Domain != site.Domain {
		return nil
	}
	if w.Host == "" { // imports made before the domain could be chosen
		w.Host = site.Domain
	}
	if _, on := wpImports.Load(site.ID); w.Running && !on {
		w.Running = false
		w.Error = "importul a fost întrerupt de repornirea panoului (pasul: " + w.Step + "). Pornește-l din nou."
	}
	return &w
}

// wpTarget is the domain of a site that an import fills.
type wpTarget struct {
	host string
	pub  string // its served directory, relative to the site
	ssl  bool
	add  bool // a subdomain to be made
	off  bool // stopped
}

// wpTarget finds one of the site's domains, or checks the name of a new
// subdomain.
func (m *Manager) wpTarget(site *store.Site, host string, add bool) (t wpTarget, err error) {
	hosts, err := m.Store.SiteHosts(site.ID)
	if err != nil {
		return t, err
	}
	if add {
		name, parent, err := m.checkNewHost(site, hosts, host)
		if err != nil {
			return t, err
		}
		if parent == "" {
			return t, fmt.Errorf("%s nu e un subdomeniu al site-ului", name)
		}
		return wpTarget{host: name, pub: store.SiteHost{Host: name}.DocRoot(), add: true, off: site.Suspended}, nil
	}
	if host == site.Domain {
		return wpTarget{host: host, pub: site.DocRoot(), ssl: site.SSL, off: site.Stopped()}, nil
	}
	for i := range hosts {
		if h := &hosts[i]; h.Host == host {
			return wpTarget{host: host, pub: h.DocRoot(), ssl: h.SSL || m.SharedCert(host) != "", off: site.Suspended || h.Stopped}, nil
		}
	}
	return t, errors.New("alege domeniul în care se importă")
}

// StartWPImport begins the import of an archive from WPBackups in the
// background, into host: one of the site's domains or, with add, a new
// subdomain. dump is needed only when no dump matches the archive's name.
func (m *Manager) StartWPImport(siteID int64, archive, dump, host string, add bool) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if !m.WPImportOn(site) {
		return errors.New("importul merge doar în site-uri PHP, cu MariaDB pornit")
	}
	if site.CMSStatus == "installing" {
		return errors.New("WordPress se instalează acum: încearcă după ce se termină")
	}
	list, dumps := m.WPBackups(site)
	i := slices.IndexFunc(list, func(b WPBackup) bool { return b.Path == archive })
	if i < 0 {
		return errors.New("arhiva nu e în backup/ sau tmp/")
	}
	if list[i].Dump != "" {
		dump = list[i].Dump
	}
	if !slices.Contains(dumps, dump) {
		return fmt.Errorf("nu am găsit baza de date pentru %s: urcă lângă ea fișierul %s.sql.gz", path.Base(archive), wpBase(archive))
	}
	t, err := m.wpTarget(site, host, add)
	if err != nil {
		return err
	}
	// The same lock as a Git deploy: both replace the site's files.
	mu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return errors.New("un import sau un deploy rulează deja pentru acest site")
	}
	w := &WPImport{Domain: site.Domain, Host: t.host, NewHost: t.add, Running: true, Started: time.Now(), Archive: archive, Dump: dump}
	wpImports.Store(siteID, true)
	m.wpStep(siteID, w, "Pornire")
	go func() {
		defer mu.(*sync.Mutex).Unlock()
		defer wpImports.Delete(siteID)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		err := m.importWordPress(ctx, site, t, w)
		w.Running, w.Ended = false, time.Now()
		if err != nil {
			w.Error = err.Error()
			log.Printf("import %s: %v", t.host, err)
		}
		m.wpSave(siteID, w)
		if m.Notify == nil {
			return
		}
		if err != nil {
			m.Notify("Import eșuat: "+t.host, w.Error)
			return
		}
		body := fmt.Sprintf("Fișiere: %d\nBaza de date: %s (%d tabele)\nAdresa veche: %s\n", w.Files, w.DB, w.Tables, w.OldHost)
		for _, x := range w.Warnings {
			body += "\nAtenție: " + x
		}
		m.Notify(w.Name()+" importat: "+t.host, body)
	}()
	return nil
}

func (m *Manager) wpSave(id int64, w *WPImport) {
	b, _ := json.Marshal(w)
	if err := m.Store.SetSetting(wpImportKey(id), string(b)); err != nil {
		log.Printf("import wordpress %s: %v", w.Domain, err)
	}
}

func (m *Manager) wpStep(id int64, w *WPImport, step string) {
	w.Step = step
	m.wpSave(id, w)
}

// wpFound is a WordPress directory in the unpacked archive.
type wpFound struct {
	dir string // relative to the site
	src string // its wp-config.php
	cfg wpimport.Config
}

// findWordPress looks for wp-config.php next to wp-includes. FastPanel
// archives keep the full path of the old server (var/www/<user>/data/www/
// <domain>) and may hold several sites.
func findWordPress(fm *files.FM, stage string) (found []wpFound, bad error) {
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		ents, err := fm.ReadDir(dir)
		if err != nil || depth > 12 {
			return
		}
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		if _, err := fm.Stat(dir + "/wp-includes/version.php"); err == nil {
			if src, err := fm.ReadText(dir + "/wp-config.php"); err == nil {
				if cfg, err := wpimport.ReadConfig(src); err == nil {
					found = append(found, wpFound{dir, src, cfg})
				} else {
					bad = err
				}
			}
		}
		for _, e := range ents {
			if n := e.Name(); e.IsDir() && n != "wp-content" && n != "wp-includes" && n != "wp-admin" && n != "node_modules" && n != ".git" {
				walk(dir+"/"+n, depth+1)
			}
		}
	}
	walk(stage, 0)
	return found, bad
}

// pickWordPress chooses the install the dump belongs to.
func pickWordPress(found []wpFound, dumpDB string) (wpFound, error) {
	if len(found) == 1 {
		return found[0], nil
	}
	var match []wpFound
	for _, f := range found {
		if dumpDB != "" && f.cfg.DBName == dumpDB {
			match = append(match, f)
		}
	}
	if len(match) == 1 {
		return match[0], nil
	}
	return wpFound{}, fmt.Errorf("arhiva are %d site-uri WordPress și nu e clar căruia îi aparține baza de date %q", len(found), dumpDB)
}

const wpHtaccess = `# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
`

func (m *Manager) importWordPress(ctx context.Context, site *store.Site, t wpTarget, w *WPImport) (err error) {
	root := m.OLS.SiteRoot(site.Domain)
	fm, err := files.Open(root)
	if err != nil {
		return err
	}
	defer fm.Close()

	m.wpStep(site.ID, w, "Dezarhivez fișierele")
	stage := fmt.Sprintf("tmp/wp-import-%d", time.Now().UnixNano())
	defer func() {
		if rerr := fm.Remove(stage); rerr != nil {
			log.Printf("%s: %s: %v", site.Domain, stage, rerr)
		}
	}()
	if err := fm.Mkdir(stage + "/new"); err != nil {
		return err
	}
	if _, err := fm.Extract(w.Archive, stage+"/new"); err != nil {
		return fmt.Errorf("dezarhivarea %s: %w", w.Archive, err)
	}
	found, bad := findWordPress(fm, stage+"/new")
	if len(found) == 0 {
		if projects := laravel.FindDeep(fm, stage+"/new"); len(projects) > 0 {
			return m.importLaravel(ctx, site, t, w, fm, stage, projects)
		}
		if bad != nil {
			return bad
		}
		return errors.New("arhiva nu conține un site WordPress (wp-config.php lângă wp-includes) și nici un proiect Laravel (artisan lângă composer.json)")
	}
	dumpDB, err := dumpDatabase(fm, w.Dump)
	if err != nil {
		return err
	}
	wp, err := pickWordPress(found, dumpDB)
	if err != nil {
		return err
	}
	if wp.cfg.Multisite {
		return errors.New("e o rețea WordPress (multisite): nu se poate importa automat")
	}
	w.Source = strings.TrimPrefix(strings.TrimPrefix(wp.dir, stage+"/new"), "/")
	if dumpDB != "" && wp.cfg.DBName != "" && dumpDB != wp.cfg.DBName {
		return fmt.Errorf("fișierul SQL e al bazei %s, dar site-ul din arhivă folosește baza %s: nu sunt perechea corectă", dumpDB, wp.cfg.DBName)
	}
	if n := len(found) - 1; n > 0 {
		w.Warnings = append(w.Warnings, fmt.Sprintf("arhiva mai conține %d site-uri WordPress, care nu au fost importate", n))
	}

	m.wpStep(site.ID, w, "Creez baza de date")
	d, pass, drop, err := m.newSiteDB(ctx, site, t.host, "wp")
	if err != nil {
		return err
	}
	w.DB = d.Name
	swapped := false
	defer func() { // the live site was not touched: leave nothing behind
		if err != nil && !swapped {
			err, w.DB = drop(err), ""
		}
	}()

	m.wpStep(site.ID, w, "Import baza de date")
	db, err := m.SiteDB(d.Name, d.User, pass)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := importDump(ctx, fm, db, w.Dump); err != nil {
		return err
	}
	tables, err := wpimport.Tables(ctx, db, wp.cfg.Prefix)
	if err != nil {
		return err
	}
	w.Tables = len(tables)
	home, err := wpimport.Option(ctx, db, wp.cfg.Prefix, "home")
	if err != nil {
		return fmt.Errorf("baza importată nu e a acestui site: nu are tabelul %soptions cu adresa site-ului (%w)", wp.cfg.Prefix, err)
	}
	host, homePath, err := wpimport.Address(home)
	if err != nil {
		return err
	}
	siteurl, err := wpimport.Option(ctx, db, wp.cfg.Prefix, "siteurl")
	if err != nil {
		return err
	}
	if _, p, err := wpimport.Address(siteurl); err != nil || p != homePath || p != "" {
		return fmt.Errorf("WordPress era instalat într-un subdirector (%s): nu se poate importa automat", siteurl)
	}
	w.OldHost = host

	m.wpStep(site.ID, w, "Actualizez adresa site-ului în baza de date")
	oldPath := oldRoot(w.Source)
	rep := wpimport.NewReplacer(host, t.host, oldPath, filepath.Join(root, t.pub))
	changed, tooLong, err := wpimport.ReplaceAll(ctx, db, wp.cfg.Prefix, rep)
	if err != nil {
		return fmt.Errorf("înlocuirea adresei vechi: %w", err)
	}
	w.Replaced = changed
	if tooLong > 0 {
		w.Warnings = append(w.Warnings, fmt.Sprintf("în %d locuri adresa nouă nu a încăput în baza de date și a rămas cea veche", tooLong))
	}

	m.wpStep(site.ID, w, "Scriu wp-config.php și verific conexiunea")
	src, err := wpimport.Rewrite(rep.Text(wp.src), wpimport.Settings{DBName: d.Name, DBUser: d.User, DBPassword: pass, DBHost: m.dbHost(), Domain: t.host})
	if err != nil {
		return err
	}
	if err := fm.WriteText(wp.dir+"/wp-config.php", src); err != nil {
		return err
	}
	if err := m.checkWPConfig(ctx, fm, wp.dir+"/wp-config.php", wp.cfg.Prefix); err != nil {
		return fmt.Errorf("conexiunea cu datele din wp-config.php nu merge: %w", err)
	}
	if err := prepareWPFiles(ctx, fm, db, wp, rep, w); err != nil {
		return err
	}
	if w.Files, err = openModes(filepath.Join(root, wp.dir)); err != nil {
		return err
	}

	if t.add { // only now, so that a bad backup leaves no empty subdomain
		if err := m.addImportHost(ctx, site, &t, fm, w); err != nil {
			return err
		}
	}

	m.wpStep(site.ID, w, "Salvez fișierele vechi și pun site-ul nou")
	if err := m.swapSite(site, t, fm, wp.dir, stage+"/old", w); err != nil {
		if t.add {
			err = fmt.Errorf("%w (subdomeniul %s a fost creat și a rămas)", err, t.host)
		}
		return err
	}
	swapped = true
	w.Config = t.pub + "/wp-config.php"
	if err := m.clearWebDir(site, t.host); err != nil {
		return err
	}
	if t.host == site.Domain {
		_ = m.Store.SetSiteCMS(site.ID, "wordpress", "ok")
	}
	m.SweepSecretsLogged(site.ID)
	if m.MalwareOn() { // what comes from another server may be infected
		if err := m.MalwareScan(site.ID, true); err != nil {
			log.Printf("%s: scanare după import: %v", site.Domain, err)
		}
	}
	if t.off {
		w.Warnings = append(w.Warnings, t.host+" e oprit: pornește-l ca să verifici paginile")
		return nil
	}
	m.wpStep(site.ID, w, "Verific site-ul")
	if err := m.Restart(ctx, site.ID); err != nil { // fresh PHP processes
		w.Warnings = append(w.Warnings, "repornirea site-ului: "+err.Error())
	}
	m.purgeLogged(site)
	m.checkWPPage(ctx, site, t, w)
	return nil
}

// addImportHost makes the new subdomain of an import.
func (m *Manager) addImportHost(ctx context.Context, site *store.Site, t *wpTarget, fm *files.FM, w *WPImport) error {
	m.wpStep(site.ID, w, "Creez subdomeniul "+t.host)
	h, err := m.AddHost(ctx, site.ID, t.host, false)
	if h == nil {
		return fmt.Errorf("subdomeniul %s: %w", t.host, err)
	}
	if err != nil {
		w.Warnings = append(w.Warnings, err.Error())
	}
	t.ssl = m.SharedCert(t.host) != ""
	if !t.off {
		m.waitHost(ctx, fm, *t)
	}
	return nil
}

func dumpDatabase(fm *files.FM, p string) (string, error) {
	f, err := fm.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r, err := sqldump.OpenDump(f)
	if err != nil {
		return "", err
	}
	return sqldump.DumpDatabase(r), nil
}

func importDump(ctx context.Context, fm *files.FM, db *sql.DB, p string) error {
	f, err := fm.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := sqldump.OpenDump(f)
	if err != nil {
		return err
	}
	_, err = sqldump.Import(ctx, db, r, "SET SESSION sql_mode='NO_AUTO_VALUE_ON_ZERO'", "SET SESSION foreign_key_checks=0")
	return err
}

// clearWebDir serves a domain's whole directory again, after WordPress took
// the place of a Laravel project.
func (m *Manager) clearWebDir(site *store.Site, host string) error {
	for _, h := range m.Hosts(site) {
		if h.Host != host || h.WebDir == "" {
			continue
		}
		if err := m.setWebDir(site, h.ID, ""); err != nil {
			return err
		}
		return m.Apply()
	}
	return nil
}

// oldRoot is the site's directory on the old server, when the archive kept
// full paths ("" = unknown).
func oldRoot(source string) string {
	top, rest, _ := strings.Cut(source, "/")
	if rest != "" && slices.Contains([]string{"var", "home", "srv", "www", "usr", "opt"}, top) {
		return "/" + source
	}
	return ""
}

// checkWPConfig connects with what is really written in the file.
func (m *Manager) checkWPConfig(ctx context.Context, fm *files.FM, p, prefix string) error {
	src, err := fm.ReadText(p)
	if err != nil {
		return err
	}
	c, err := wpimport.Credentials(src)
	if err != nil {
		return err
	}
	db, err := m.SiteDB(c.DBName, c.DBUser, c.DBPassword)
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = wpimport.Option(ctx, db, prefix, "siteurl")
	return err
}

// prepareWPFiles changes the few files that name the old server.
func prepareWPFiles(ctx context.Context, fm *files.FM, db *sql.DB, wp wpFound, rep *wpimport.Replacer, w *WPImport) error {
	for _, n := range []string{".htaccess", ".user.ini", "wordfence-waf.php", "wp-content/advanced-cache.php"} {
		src, err := fm.ReadText(wp.dir + "/" + n)
		if err != nil {
			continue
		}
		if now := rep.Text(src); now != src {
			if err := fm.WriteText(wp.dir+"/"+n, now); err != nil {
				return err
			}
		}
	}
	// An object cache (Redis, Memcached) of the old server stops the whole
	// site when that service is missing here.
	if _, err := fm.Stat(wp.dir + "/wp-content/object-cache.php"); err == nil {
		if err := fm.Rename(wp.dir+"/wp-content/object-cache.php", wp.dir+"/wp-content/object-cache.php.dezactivat"); err != nil {
			return err
		}
		w.Warnings = append(w.Warnings, "cache-ul de obiecte (Redis/Memcached) al serverului vechi a fost dezactivat: wp-content/object-cache.php.dezactivat")
	}
	// The old server ran nginx, whose rules are not in the archive.
	if _, err := fm.Stat(wp.dir + "/.htaccess"); errors.Is(err, fs.ErrNotExist) {
		if v, _ := wpimport.Option(ctx, db, wp.cfg.Prefix, "permalink_structure"); v != "" {
			return fm.WriteText(wp.dir+"/.htaccess", wpHtaccess)
		}
	}
	return nil
}

// openModes lets PHP, which runs as the site's user, write the files, as
// WordPress needs for updates and uploads. It returns how many files there are.
func openModes(dir string) (n int, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o775|os.ModeSetgid)
		}
		n++
		if p == filepath.Join(dir, "wp-config.php") {
			return os.Chmod(p, 0o640)
		}
		return os.Chmod(p, 0o664)
	})
	return n, err
}

// swapSite archives the current files to backup/import/<domain>/, then puts the
// prepared ones in their place. A failure puts the old ones back.
func (m *Manager) swapSite(site *store.Site, t wpTarget, fm *files.FM, from, old string, w *WPImport) (err error) {
	smu, _ := sweepLocks.LoadOrStore(site.ID, &sync.Mutex{})
	smu.(*sync.Mutex).Lock()
	defer smu.(*sync.Mutex).Unlock()

	root, pub := m.OLS.SiteRoot(site.Domain), t.pub
	keep := map[string]bool{".well-known": true}
	if pub == files.PublicDir {
		hosts, err := m.Store.SiteHosts(site.ID)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			keep[h.Host] = true
		}
	}
	prefix, public := inPublic(pub)
	cur, err := fm.ReadDir(pub)
	if err != nil {
		return err
	}
	var gone []string
	for _, e := range cur {
		// As at a Git deploy, the link of a moved secret stays, unless the
		// new site brings that file itself.
		stays := public && fm.MovedLink(prefix+e.Name())
		if stays {
			_, err := fm.Stat(from + "/" + e.Name())
			stays = err != nil
		}
		if !keep[e.Name()] && !stays {
			gone = append(gone, e.Name())
		}
	}
	if len(gone) > 1 || len(gone) == 1 && gone[0] != "index.html" { // more than the welcome page
		rel := path.Join("backup", "import", t.host) // each domain keeps its own last ones
		dir := filepath.Join(root, rel)
		if err := os.MkdirAll(dir, 0o770); err != nil {
			return err
		}
		m.openPrivate(site)
		name := backup.ArchiveName(t.host, time.Now())
		unread, err := backup.WriteArchive(filepath.Join(dir, name), filepath.Join(root, pub), nil, "")
		if err == nil && len(unread) > 0 {
			err = fmt.Errorf("fișier care nu poate fi citit: %s", unread[0])
		}
		if err != nil {
			return fmt.Errorf("copia fișierelor vechi: %w", err)
		}
		_, _ = backup.PruneArchives(dir, wpKeepPrevious)
		w.Previous = rel + "/" + name
	}

	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		for _, f := range slices.Backward(undo) {
			err = errors.Join(err, f())
		}
	}()
	move := func(a, b string) error {
		if err := fm.Rename(a, b); err != nil {
			return fmt.Errorf("mutarea %s: %w", a, err)
		}
		undo = append(undo, func() error { return fm.Rename(b, a) })
		return nil
	}
	if err := fm.Mkdir(old); err != nil {
		return err
	}
	for _, n := range gone {
		if err := move(pub+"/"+n, old+"/"+n); err != nil {
			return err
		}
	}
	ents, err := fm.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if keep[e.Name()] {
			if _, err := os.Lstat(filepath.Join(root, pub, e.Name())); err == nil {
				continue
			}
		}
		if err := move(from+"/"+e.Name(), pub+"/"+e.Name()); err != nil {
			return err
		}
	}
	return nil
}

// url is the domain's home page.
func (t wpTarget) url() string {
	if t.ssl {
		return "https://" + t.host + "/"
	}
	return "http://" + t.host + "/"
}

// waitHost waits until the web server serves a new domain from its own
// directory: before it reloads, the panel answers for unknown names and the
// check of the home page would look at the wrong site.
func (m *Manager) waitHost(ctx context.Context, fm *files.FM, t wpTarget) {
	token := auth.RandomToken(18)
	p := t.pub + "/hpanel-" + token[:8] + ".txt"
	if err := fm.WriteText(p, token); err != nil {
		log.Printf("%s: %v", t.host, err)
		return
	}
	defer fm.Remove(p)
	for range 30 {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, body, _, err := m.webGet(rctx, t.url()+path.Base(p), nil)
		cancel()
		if err == nil && strings.TrimSpace(string(body)) == token {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	log.Printf("%s: serverul web nu servește încă subdomeniul", t.host)
}

// Composer's message when a plugin needs another PHP.
var phpNeededRe = regexp.MustCompile(`require a PHP version "([<>=^~0-9. ]{1,20})"`)

// checkWPPage asks the web server for the home page. What it finds is a
// warning: the files and the database are in place by now.
func (m *Manager) checkWPPage(ctx context.Context, site *store.Site, t wpTarget, w *WPImport) {
	u := t.url()
	last := ""
	for i := range 6 { // the web server reloads in the background
		if i > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		resp, body, _, err := m.webGet(rctx, u, http.Header{"Cache-Control": {"no-cache"}})
		cancel()
		switch {
		case err != nil:
			last = err.Error()
		case strings.Contains(string(body), "Error establishing a database connection"):
			last = "WordPress nu se conectează la baza de date"
		case resp.StatusCode >= 400:
			last = fmt.Sprintf("HTTP %d", resp.StatusCode)
			if v := phpNeededRe.FindSubmatch(body); v != nil {
				w.Warnings = append(w.Warnings, fmt.Sprintf("prima pagină nu se încarcă: un plugin cere PHP %s, iar site-ul folosește PHP %s. Schimbă versiunea în tab-ul PHP", v[1], site.PHPVersion))
				return
			}
		case resp.StatusCode >= 300:
			w.Checked = fmt.Sprintf("%s (HTTP %d spre %s)", u, resp.StatusCode, resp.Header.Get("Location"))
			return
		default:
			w.Checked = fmt.Sprintf("%s (HTTP %d)", u, resp.StatusCode)
			return
		}
	}
	w.Warnings = append(w.Warnings, "prima pagină nu se încarcă corect ("+last+"): vezi logurile site-ului; cauza obișnuită e un plugin sau o temă care cere altă versiune de PHP")
}
