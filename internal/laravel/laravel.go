// Package laravel recognises Laravel projects in a site's files and edits
// their .env. It runs nothing of the project: package sites does that, as the
// site's Linux user.
package laravel

import (
	"encoding/json"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/files"
)

// PublicDir is the only part of a project that visitors may reach.
const PublicDir = "public"

// Project is a Laravel project found in a directory.
type Project struct {
	Dir     string // relative to the site
	Sub     string // the directory's name inside the searched one ("" = itself)
	Version string // the installed framework, or the constraint in composer.json
	// Installed: Version is of the framework in vendor/ or composer.lock.
	Installed bool
	PHP       string   // the PHP constraint of the project and of its framework
	Exts      []string // extensions named in composer.json, without "ext-"

	Vendor bool // composer install was run
	Env    bool // .env exists
	Key    bool // APP_KEY is set
	Debug  bool // errors are shown to visitors
	// NoAssets: the project has a Vite build that was not made or uploaded.
	NoAssets bool
	// StorageLink: public/storage exists.
	StorageLink bool
	DB          DB
}

// WebDir is what must be served, relative to the searched directory.
func (p *Project) WebDir() string { return path.Join(p.Sub, PublicDir) }

// nameRe are the directory names used in the web server's configuration and
// in commands.
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)

// ValidWebDir checks a path made by Project.WebDir.
func ValidWebDir(d string) bool {
	if d == PublicDir {
		return true
	}
	sub, ok := strings.CutSuffix(d, "/"+PublicDir)
	return ok && nameRe.MatchString(sub)
}

type composerJSON struct {
	Require map[string]string `json:"require"`
}

// readJSON decodes a file of the project; its owner wrote it, so its size is
// limited.
func readJSON(fm *files.FM, p string, v any) bool {
	f, err := fm.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return json.NewDecoder(io.LimitReader(f, 16<<20)).Decode(v) == nil
}

func isFile(fm *files.FM, p string) bool {
	fi, err := fm.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// At describes the project in dir, or returns nil: Laravel has an artisan
// file and requires laravel/framework (a package for Laravel does not have
// the first, Lumen does not have the second).
func At(fm *files.FM, dir string) *Project {
	if !isFile(fm, dir+"/artisan") {
		return nil
	}
	var c composerJSON
	if !readJSON(fm, dir+"/composer.json", &c) || c.Require["laravel/framework"] == "" {
		return nil
	}
	p := &Project{Dir: dir, Version: c.Require["laravel/framework"], PHP: c.Require["php"]}
	for k := range c.Require {
		if x, ok := strings.CutPrefix(strings.ToLower(k), "ext-"); ok {
			p.Exts = append(p.Exts, x)
		}
	}
	sort.Strings(p.Exts)
	p.Vendor = isFile(fm, dir+"/vendor/autoload.php")
	if v := frameworkVersion(fm, dir, p.Vendor); v != "" {
		p.Version, p.Installed = v, true
	}
	if src, err := fm.ReadText(dir + "/.env"); err == nil {
		e := ParseEnv(src)
		p.Env, p.Key, p.DB = true, e.Get("APP_KEY") != "", e.DB()
		p.Debug = truthy(e.Get("APP_DEBUG"))
	}
	if _, err := fm.Stat(dir + "/public/storage"); err == nil {
		p.StorageLink = true
	}
	for _, n := range []string{"vite.config.js", "vite.config.ts", "vite.config.mjs"} {
		if isFile(fm, dir+"/"+n) && !isFile(fm, dir+"/public/build/manifest.json") {
			p.NoAssets = true
		}
	}
	return p
}

var versionRe = regexp.MustCompile(`const VERSION = '([0-9][0-9A-Za-z.-]{0,30})'`)

func frameworkVersion(fm *files.FM, dir string, vendor bool) string {
	if vendor {
		if src, err := fm.ReadText(dir + "/vendor/laravel/framework/src/Illuminate/Foundation/Application.php"); err == nil {
			if m := versionRe.FindStringSubmatch(src); m != nil {
				return m[1]
			}
		}
	}
	var lock struct {
		Packages []struct{ Name, Version string }
	}
	if readJSON(fm, dir+"/composer.lock", &lock) {
		for _, p := range lock.Packages {
			if p.Name == "laravel/framework" {
				return strings.TrimPrefix(p.Version, "v")
			}
		}
	}
	return ""
}

// Find looks for projects in dir, or else in its direct subdirectories: an
// archive made on another computer often holds one directory.
func Find(fm *files.FM, dir string) []*Project {
	if p := At(fm, dir); p != nil {
		return []*Project{p}
	}
	ents, err := fm.ReadDir(dir)
	if err != nil {
		return nil
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	var out []*Project
	for _, e := range ents {
		if !e.IsDir() || !nameRe.MatchString(e.Name()) || len(out) == 10 {
			continue
		}
		if p := At(fm, dir+"/"+e.Name()); p != nil {
			p.Sub = e.Name()
			out = append(out, p)
		}
	}
	return out
}

// FindDeep looks in a whole unpacked archive, which may keep the old
// server's full paths and several sites.
func FindDeep(fm *files.FM, dir string) (out []*Project) {
	skip := []string{"vendor", "node_modules", ".git", "storage"}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > 12 || len(out) >= 50 {
			return
		}
		if p := At(fm, dir); p != nil {
			out = append(out, p)
			return // a project inside another one is part of it
		}
		ents, err := fm.ReadDir(dir)
		if err != nil {
			return
		}
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		for _, e := range ents {
			if e.IsDir() && !slices.Contains(skip, e.Name()) {
				walk(dir+"/"+e.Name(), depth+1)
			}
		}
	}
	walk(dir, 0)
	return out
}

// Extensions Laravel itself needs; pdo_mysql is for the panel's databases.
var baseExts = []string{"ctype", "curl", "dom", "fileinfo", "filter", "hash", "mbstring", "openssl", "pdo", "session", "tokenizer", "xml"}

// NeededExts are the PHP extensions the project cannot run without.
func (p *Project) NeededExts() []string {
	out := slices.Clone(baseExts)
	switch p.DB.Driver {
	case "", "mysql", "mariadb":
		out = append(out, "pdo_mysql")
	case "pgsql":
		out = append(out, "pdo_pgsql")
	case "sqlite":
		out = append(out, "pdo_sqlite")
	}
	for _, x := range p.Exts {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// Htaccess is Laravel's own public/.htaccess; a project that ran under nginx
// may come without it, and then only the home page works.
const Htaccess = `<IfModule mod_rewrite.c>
    <IfModule mod_negotiation.c>
        Options -MultiViews -Indexes
    </IfModule>

    RewriteEngine On

    # Handle Authorization Header
    RewriteCond %{HTTP:Authorization} .
    RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]

    # Redirect Trailing Slashes If Not A Folder...
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_URI} (.+)/$
    RewriteRule ^ %1 [L,R=301]

    # Send Requests To Front Controller...
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
</IfModule>
`

// WriteDirs are the directories a project writes in; Git and archives leave
// out the empty ones.
var WriteDirs = []string{"bootstrap/cache", "storage/app/public", "storage/framework/cache/data", "storage/framework/sessions", "storage/framework/views", "storage/logs"}

// LastError is the newest error in the project's log ("" = none).
func LastError(fm *files.FM, dir string) string {
	ents, err := fm.ReadDir(dir + "/storage/logs")
	if err != nil {
		return ""
	}
	name := ""
	for _, e := range ents { // laravel.log, or one per day
		if n := e.Name(); e.Mode().IsRegular() && strings.HasPrefix(n, "laravel") && strings.HasSuffix(n, ".log") && (name == "" || n > name) {
			name = n
		}
	}
	if name == "" {
		return ""
	}
	f, err := fm.Open(dir + "/storage/logs/" + name)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > 256<<10 {
		_, _ = f.Seek(-256<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(io.LimitReader(f, 256<<10))
	last := ""
	for _, l := range strings.Split(string(b), "\n") {
		if _, msg, ok := strings.Cut(l, ".ERROR: "); ok {
			last = msg
		}
	}
	if i := strings.Index(last, ` {"`); i > 0 {
		last = last[:i]
	}
	if r := []rune(last); len(r) > 300 {
		last = string(r[:300]) + "…"
	}
	return last
}
