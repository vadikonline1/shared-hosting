package sites

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/sqlite2my"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// SQLiteImporter is a DBDumper that also takes SQLite files (MariaDB).
type SQLiteImporter interface {
	ImportSQLite(ctx context.Context, db, password, path string) (sqlite2my.Result, error)
}

// DBFile is a file of the site that can be imported into a database.
type DBFile struct {
	Path, Name string // Name is the path inside its group
	SQLite     bool
	Size       int64
	At         time.Time
}

// DBFiles are the files found in one place.
type DBFiles struct {
	Place string
	Files []DBFile
}

var (
	sqlFileRe    = regexp.MustCompile(`(?i)\.sql(\.gz)?$`)
	sqliteFileRe = regexp.MustCompile(`(?i)\.(sqlite3?|db3?)$`)
)

// busyDirRe matches what the panel itself is working on in tmp/.
var busyDirRe = regexp.MustCompile(`^tmp/(golire|copiere|import|composer)-`)

// stagedRe is what files.Stage puts before the name of an upload.
var stagedRe = regexp.MustCompile(`^\d{19}-`)

const maxDBFiles = 50

// FindDBFiles looks for SQL dumps and SQLite databases where they usually
// are: tmp/, backup/ and the database/ directory (or wherever the SQLite file
// is) of the Laravel projects.
func (m *Manager) FindDBFiles(site *store.Site) (out []DBFiles) {
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil
	}
	defer fm.Close()
	left := 3000
	look := func(place, dir string, depth int, more ...string) {
		g, seen := DBFiles{Place: place}, map[string]bool{}
		add := func(p string) {
			fi, err := fm.Stat(p) // a secret can be a link into private_html
			if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || seen[p] {
				return
			}
			lite := sqliteFileRe.MatchString(p)
			if lite && !isSQLite(fm, p) {
				return
			}
			seen[p] = true
			g.Files = append(g.Files, DBFile{Path: p, Name: strings.TrimPrefix(p, dir+"/"), SQLite: lite, Size: fi.Size(), At: fi.ModTime()})
		}
		var walk func(dir string, depth int)
		walk = func(dir string, depth int) {
			ents, err := fm.ReadDir(dir)
			if err != nil {
				return
			}
			for _, e := range ents {
				if left--; left < 0 {
					return
				}
				p := path.Join(dir, e.Name())
				switch {
				case e.IsDir():
					if depth > 0 && !strings.HasPrefix(e.Name(), ".") && !busyDirRe.MatchString(p) {
						walk(p, depth-1)
					}
				case sqlFileRe.MatchString(p), sqliteFileRe.MatchString(p):
					add(p)
				}
			}
		}
		walk(dir, depth)
		for _, p := range more {
			add(p)
		}
		slices.SortFunc(g.Files, func(a, b DBFile) int { return cmp.Or(b.At.Compare(a.At), cmp.Compare(a.Path, b.Path)) })
		if len(g.Files) > maxDBFiles {
			g.Files = g.Files[:maxDBFiles]
		}
		if len(g.Files) > 0 {
			out = append(out, g)
		}
	}
	look("tmp/", "tmp", 3)
	project := func(host, dir string) {
		for _, p := range m.ownLaravel(site, dir, laravel.Find(fm, dir)) {
			n := len(out)
			look("Laravel "+host, p.Dir+"/database", 2, laravel.FindSQLite(fm, m.OLS.SiteRoot(site.Domain), p.Dir)...)
			if len(out) > n {
				for i, f := range out[n].Files {
					out[n].Files[i].Name = strings.TrimPrefix(f.Path, p.Dir+"/")
				}
			}
		}
	}
	project(site.Domain, site.DocRoot())
	hosts, _ := m.Store.SiteHosts(site.ID)
	for _, h := range hosts {
		project(h.Host, h.DocRoot())
	}
	look("backup/", "backup", 1)
	return out
}

func isSQLite(fm *files.FM, p string) bool {
	f, err := fm.Open(p)
	if err != nil {
		return errors.Is(err, fs.ErrPermission) // opened for the panel at the import
	}
	defer f.Close()
	return sqlite2my.Is(f)
}

// ImportDB loads a file of the site into one of its databases: SQL (also
// .gz), or a SQLite database. What was in the database stays 72 hours in tmp/.
func (m *Manager) ImportDB(ctx context.Context, site *store.Site, dbID int64, rel string) (string, error) {
	if m.Backups == nil {
		return "", errors.New("backup-ul nu e configurat")
	}
	d, err := m.Store.Database(dbID)
	if err != nil || d.SiteID != site.ID {
		return "", store.ErrNotFound
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return "", err
	}
	defer fm.Close()
	// Opened through os.Root: the file cannot lie outside the site.
	var f *os.File
	err = m.WithAccess(site, func() (err error) { f, err = fm.Open(rel); return err })
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("alege un fișier SQL sau SQLite din site")
	}
	lite := sqlite2my.Is(f)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	name := stagedRe.ReplaceAllString(path.Base(rel), "")
	dumper := m.Backups.Dumper
	if d.IsPostgres() {
		if dumper = m.Backups.PGDumper; dumper == nil {
			return "", errors.New("lipsește psql")
		}
	}
	into, ok := dumper.(SQLiteImporter)
	if lite && !ok {
		return "", errors.New("o bază SQLite se poate importa doar într-o bază MariaDB")
	}

	if err := os.MkdirAll(m.Backups.TmpDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(m.Backups.TmpDir, "import-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	kept, err := keepOld(ctx, fm, dumper, d.Name, tmp)
	if err != nil {
		return "", fmt.Errorf("nu am putut salva conținutul de acum al bazei, așa că nu am importat nimic: %w", err)
	}
	if kept != "" {
		kept = ". Conținutul dinainte al bazei e 72 de ore în " + kept
	}
	// The account of phpMyAdmin and pgAdmin, with the password they use: it
	// reaches this database only, and they stay connected.
	_, pass, err := m.DBToolAccess(ctx, d)
	if err != nil {
		return "", err
	}
	if !lite {
		if err := dumper.Import(ctx, d.Name, pass, f); err != nil {
			return "", fmt.Errorf("%w%s", err, kept)
		}
		return name + " a fost importat în " + d.Name + kept, nil
	}
	// SQLite opens files by name, so it gets a copy that the site can't
	// change meanwhile. -wal holds changes that are not in the file yet.
	db := filepath.Join(tmp, "db.sqlite")
	if err := copyOut(f, db); err != nil {
		return "", err
	}
	if w, err := fm.Open(rel + "-wal"); err == nil {
		err = copyOut(w, db+"-wal")
		w.Close()
		if err != nil {
			return "", err
		}
	}
	res, err := into.ImportSQLite(ctx, d.Name, pass, db)
	if err != nil {
		return "", fmt.Errorf("%s: %w. Baza a rămas cum era", name, err)
	}
	return name + " a fost importat în " + d.Name + ": " + res.String() + kept, nil
}

func copyOut(r io.Reader, p string) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// keepOld saves a database that has tables in the site's tmp/, where it can
// be imported back, and returns the file's path ("" = it was empty).
func keepOld(ctx context.Context, fm *files.FM, dumper DBDumper, name, tmp string) (string, error) {
	p := filepath.Join(tmp, "old.sql")
	if err := dumper.Dump(ctx, name, p); err != nil {
		return "", err
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer os.Remove(p)
	defer f.Close()
	// The first table or view of a dump comes right after its header.
	head, err := io.ReadAll(io.LimitReader(f, 256<<10))
	if err != nil {
		return "", err
	}
	if !bytes.Contains(head, []byte("\nCREATE ")) && !bytes.Contains(head, []byte("CREATE TABLE")) {
		return "", nil
	}
	if err := fm.Mkdir("tmp"); err != nil {
		return "", err
	}
	out := "inainte-de-import-" + name + "-" + time.Now().Format("20060102-150405") + ".sql.gz"
	pr, pw := io.Pipe()
	go func() {
		z := gzip.NewWriter(pw)
		_, err := io.Copy(z, io.MultiReader(bytes.NewReader(head), f))
		pw.CloseWithError(errors.Join(err, z.Close()))
	}()
	err = fm.Upload("tmp", out, pr)
	pr.Close()
	if err != nil {
		_ = fm.RemoveOne("tmp/" + out)
		return "", err
	}
	return "tmp/" + out, nil
}
