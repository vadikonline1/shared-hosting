package laravel

import (
	"cmp"
	"errors"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/files"
)

const sqliteDefault = "database/database.sqlite"

var (
	// sqlitePathRe is the file in config/database.php when .env names none.
	sqlitePathRe    = regexp.MustCompile(`env\(\s*['"]DB_DATABASE['"]\s*,\s*(storage|database|base)_path\(\s*['"]([A-Za-z0-9_./-]+\.(?:sqlite3?|db3?))['"]\s*\)`)
	sqliteExtRe     = regexp.MustCompile(`(?i)\.(sqlite3?|db3?)$`)
	keyRe           = regexp.MustCompile(`^base64:[A-Za-z0-9+/]{21,86}={0,2}$`)
	defaultSQLiteRe = regexp.MustCompile(`['"]default['"]\s*=>\s*env\(\s*['"]DB_CONNECTION['"]\s*,\s*['"]sqlite['"]`)
	windowsPathRe   = regexp.MustCompile(`^[A-Za-z]:|\\`)
)

// SQLite is the file a project keeps its database in.
type SQLite struct {
	File    string // relative to the site
	Missing bool   // Git and many archives leave it out
	// Rewrite: DB_DATABASE leads nowhere here (another computer's path, a
	// MySQL name, nothing) and must be set to File's full path.
	Rewrite bool
}

// defaultSQLite is where the project keeps its SQLite database by itself.
func defaultSQLite(fm *files.FM, dir string) string {
	if src, err := fm.ReadText(dir + "/config/database.php"); err == nil {
		if m := sqlitePathRe.FindStringSubmatch(src); m != nil {
			base := map[string]string{"storage": "storage", "database": "database", "base": ""}[m[1]]
			if p := path.Join(base, strings.TrimLeft(m[2], "/")); filepath.IsLocal(p) {
				return path.Join(dir, p)
			}
		}
	}
	return path.Join(dir, sqliteDefault)
}

// FindSQLite lists the SQLite databases with data among a project's files,
// relative to the site: the one it uses first, then the newest.
func FindSQLite(fm *files.FM, siteRoot, dir string) []string {
	type file struct {
		p  string
		at int64
	}
	var found []file
	left := 5000
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		ents, err := fm.ReadDir(path.Join(dir, rel))
		if err != nil {
			return
		}
		for _, e := range ents {
			if left--; left < 0 {
				return
			}
			p := path.Join(rel, e.Name())
			switch {
			case e.IsDir():
				if depth < 5 && !strings.HasPrefix(e.Name(), ".") && !slices.Contains([]string{"vendor", "node_modules", "tests", "storage/framework", "storage/logs"}, p) {
					walk(p, depth+1)
				}
			case e.Mode().IsRegular() && sqliteExtRe.MatchString(p) && hasSQLite(fm, path.Join(dir, p)):
				found = append(found, file{path.Join(dir, p), e.ModTime().UnixNano()})
			}
		}
	}
	walk("", 0)
	used := defaultSQLite(fm, dir)
	if src, err := fm.ReadText(dir + "/.env"); err == nil {
		if l := SQLiteOf(fm, siteRoot, dir, ParseEnv(src)); l != nil {
			used = l.File
		}
	}
	slices.SortFunc(found, func(a, b file) int {
		if (a.p == used) != (b.p == used) {
			if a.p == used {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.at, a.at)
	})
	var out []string
	for _, f := range found {
		out = append(out, f.p)
	}
	return out
}

// hasSQLite reports whether a file is a database that is not empty, or one
// that the panel may not read yet.
func hasSQLite(fm *files.FM, p string) bool {
	f, err := fm.Open(p)
	if err != nil {
		return errors.Is(err, fs.ErrPermission)
	}
	defer f.Close()
	b := make([]byte, 16)
	_, err = io.ReadFull(f, b)
	return err == nil && string(b) == "SQLite format 3\x00"
}

// KeyBeside looks for an APP_KEY that a container made and kept in a *.key
// file next to its database.
func KeyBeside(fm *files.FM, db string) string {
	ents, _ := fm.ReadDir(path.Dir(db))
	for _, e := range ents {
		if !e.Mode().IsRegular() || path.Ext(e.Name()) != ".key" || e.Size() > 200 {
			continue
		}
		if src, err := fm.ReadText(path.Join(path.Dir(db), e.Name())); err == nil && keyRe.MatchString(strings.TrimSpace(src)) {
			return strings.TrimSpace(src)
		}
	}
	return ""
}

// SQLiteOf returns the SQLite file of the project in dir, or nil when it uses
// another database or one the panel cannot follow. siteRoot is the site's
// directory as PHP sees it.
func SQLiteOf(fm *files.FM, siteRoot, dir string, e *Env) *SQLite {
	switch e.DB().Driver {
	case "sqlite":
	case "":
		// The project's own configuration decides; new ones choose SQLite.
		if src, err := fm.ReadText(dir + "/config/database.php"); err != nil || !defaultSQLiteRe.MatchString(src) {
			return nil
		}
	default:
		return nil
	}
	v := e.Get("DB_DATABASE")
	if e.Get("DB_URL") != "" || e.Get("DATABASE_URL") != "" || strings.HasPrefix(v, ":") || strings.HasPrefix(v, "file:") || strings.Contains(v, "$") {
		return nil
	}
	missing := func(p string) bool {
		_, err := fm.Stat(p)
		return errors.Is(err, fs.ErrNotExist)
	}
	std := defaultSQLite(fm, dir)
	file := ""
	switch {
	case v == "" || windowsPathRe.MatchString(v):
	case path.IsAbs(v):
		if rel, err := filepath.Rel(siteRoot, v); err == nil && filepath.IsLocal(rel) && rel != "." {
			file = rel
		}
	default:
		if p := path.Join(dir, v); filepath.IsLocal(p) {
			file = p
		}
	}
	if file != "" && missing(file) {
		switch path.Ext(file) {
		case ".sqlite", ".sqlite3", ".db":
			if !missing(std) { // never hide the data behind an empty file
				file = ""
			}
		default:
			file = ""
		}
	}
	if file == "" {
		return &SQLite{File: std, Missing: missing(std), Rewrite: e.Has("DB_DATABASE")}
	}
	return &SQLite{File: file, Missing: missing(file)}
}

// Scripts returns which of the named Composer scripts the project has.
func Scripts(fm *files.FM, dir string, names ...string) (out []string) {
	var c struct {
		Scripts map[string]any `json:"scripts"`
	}
	readJSON(fm, dir+"/composer.json", &c)
	for _, n := range names {
		if c.Scripts[n] != nil {
			out = append(out, n)
		}
	}
	return out
}
