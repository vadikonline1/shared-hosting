package laravel

import (
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/files"
)

const sqliteDefault = "database/database.sqlite"

var (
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
	std := path.Join(dir, sqliteDefault)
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
