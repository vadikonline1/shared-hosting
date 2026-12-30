package vulnscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const (
	maxFile    = 32 << 20
	maxEntries = 300_000
	maxDepth   = 9
)

// Detect lists what a site runs. kind is the site's kind in the panel. The
// site's files are not trusted: links that lead outside dir are refused and
// only regular files are opened.
//
// unreadable lists the paths that could not be read, errs why the search
// itself failed.
func Detect(ctx context.Context, dir, kind string) (found []Component, unreadable, errs []string) {
	if kind == "static" || kind == "proxy" {
		return nil, nil, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, []string{"fișierele site-ului nu se pot citi"}
	}
	defer root.Close()
	d := &detector{root: root, seen: map[string]bool{},
		php: kind == "php" || kind == "docker", npm: kind == "node" || kind == "docker",
		py: kind == "python" || kind == "docker", rust: kind == "rust" || kind == "docker"}
	n := 0
	err = fs.WalkDir(root.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if n++; n > maxEntries {
			return errTooMany
		}
		if err != nil {
			d.fail(p, err)
			return nil
		}
		if e.IsDir() {
			return d.dir(p)
		}
		if e.Type().IsRegular() {
			d.file(p)
		}
		return nil
	})
	if err != nil {
		errs = append(errs, "căutarea s-a oprit înainte de final: "+err.Error())
	}
	if d.py {
		d.python()
	}
	return d.out, d.unreadable, errs
}

var errTooMany = errors.New("prea multe fișiere")

type detector struct {
	root               *os.Root
	out                []Component
	seen               map[string]bool
	unreadable         []string
	reqs               []string // requirements.txt files
	php, npm, py, rust bool
}

func (d *detector) add(c Component) {
	c.Version = strings.TrimSpace(c.Version)
	if c.Name == "" || !plain(c.Version) {
		return
	}
	if c.Title == "" {
		c.Title = c.Name
	}
	// The same package version twice in one tree is one thing to update.
	k := c.Eco + "|" + c.Name + "|" + c.Version
	if !c.App && d.seen[k] {
		return
	}
	d.seen[k] = true
	d.out = append(d.out, c)
}

func (d *detector) fail(p string, err error) {
	if !errors.Is(err, fs.ErrNotExist) && len(d.unreadable) < 1000 {
		d.unreadable = append(d.unreadable, p)
	}
}

// read returns a file's first limit bytes; whole files must fit in it.
func (d *detector) read(p string, limit int64, whole bool) []byte {
	// Without O_NONBLOCK a pipe put there meanwhile would block forever.
	f, err := d.root.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		d.fail(p, err)
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	if whole && fi.Size() > limit {
		d.fail(p, errTooMany)
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		d.fail(p, err)
		return nil
	}
	return b
}

func (d *detector) exists(p string) bool {
	_, err := d.root.Stat(p)
	return err == nil
}

func (d *detector) dir(p string) error {
	if p == "." {
		return nil
	}
	base := path.Base(p)
	if !strings.Contains(p, "/") && slices.Contains([]string{"backup", "logs", "tmp", "venv", ".gunicorn", ".ssh", ".gnupg"}, base) {
		return fs.SkipDir
	}
	if slices.Contains([]string{".git", "uploads", "cache", ".cache", ".cargo", ".npm", "target", "__pycache__", "site-packages"}, base) || strings.Count(p, "/") >= maxDepth {
		return fs.SkipDir
	}
	switch base {
	case "vendor":
		if in := p + "/composer/installed.json"; d.php && d.exists(in) {
			d.composerInstalled(in)
			return fs.SkipDir
		}
	case "node_modules":
		parent := path.Dir(p)
		if d.npm && !slices.ContainsFunc([]string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}, func(l string) bool { return d.exists(path.Join(parent, l)) }) {
			// npm writes down what it installed.
			if l := p + "/.package-lock.json"; d.exists(l) {
				d.npmLock(l)
			}
		}
		return fs.SkipDir
	case "plugins", "themes":
		// Listed from wordpress(); what they bundle is their author's to update.
		if d.php && path.Base(path.Dir(p)) == "wp-content" {
			return fs.SkipDir
		}
	}
	return nil
}

// cmsFiles tell the version of other platforms.
var cmsFiles = []struct {
	suffix, name, title string
	re                  *regexp.Regexp
}{
	{"core/lib/Drupal.php", "drupal/core", "Drupal", regexp.MustCompile(`const VERSION\s*=\s*'([^']+)'`)},
	{"administrator/manifests/files/joomla.xml", "joomla/joomla-cms", "Joomla", regexp.MustCompile(`<version>([^<]+)</version>`)},
	{"app/AppKernel.php", "prestashop/prestashop", "PrestaShop", regexp.MustCompile(`const VERSION\s*=\s*'([^']+)'`)},
	{"src/Core/Version.php", "prestashop/prestashop", "PrestaShop", regexp.MustCompile(`const VERSION\s*=\s*'([^']+)'`)},
	{"libraries/classes/Version.php", "phpmyadmin/phpmyadmin", "phpMyAdmin", regexp.MustCompile(`const VERSION\s*=\s*'([^']+)'`)},
}

var openCartRe = regexp.MustCompile(`define\('VERSION',\s*'([0-9][^']*)'\)`)

func (d *detector) file(p string) {
	base := path.Base(p)
	switch {
	case d.php && strings.HasSuffix("/"+p, "/wp-includes/version.php"):
		d.wordpress(path.Dir(path.Dir(p)))
	case d.php && base == "composer.lock":
		if !d.exists(path.Join(path.Dir(p), "vendor/composer/installed.json")) {
			d.composerLock(p)
		}
	case d.npm && (base == "package-lock.json" || base == "npm-shrinkwrap.json"):
		d.npmLock(p)
	case d.npm && base == "yarn.lock":
		d.yarnLock(p)
	case d.npm && base == "pnpm-lock.yaml":
		d.pnpmLock(p)
	case d.py && base == "requirements.txt":
		d.reqs = append(d.reqs, p)
	case d.rust && base == "Cargo.lock":
		d.cargoLock(p)
	case d.php && base == "index.php" && d.exists(path.Join(path.Dir(p), "catalog/controller")):
		if m := openCartRe.FindSubmatch(d.read(p, 64<<10, false)); m != nil {
			d.add(Component{Eco: EcoPHP, Name: "opencart/opencart", Title: "OpenCart", Version: string(m[1]), Path: path.Dir(p), App: true})
		}
	case d.php:
		for _, c := range cmsFiles {
			if !strings.HasSuffix("/"+p, "/"+c.suffix) {
				continue
			}
			if m := c.re.FindSubmatch(d.read(p, 256<<10, false)); m != nil {
				dir := strings.TrimSuffix(strings.TrimSuffix(p, c.suffix), "/")
				d.add(Component{Eco: EcoPHP, Name: c.name, Title: c.title, Version: string(m[1]), Path: cmpDot(dir), App: true})
			}
		}
	}
}

func cmpDot(p string) string {
	if p == "" {
		return "."
	}
	return p
}

var (
	wpVersionRe = regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)
	headerName  = regexp.MustCompile(`(?mi)^[ \t/*#@]*(?:Plugin|Theme) Name:[ \t]*(.+?)[ \t\r]*(?:\*/.*)?$`)
	headerVer   = regexp.MustCompile(`(?mi)^[ \t/*#@]*Version:[ \t]*([^\s*]+)`)
	slugRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$`)
)

func (d *detector) wordpress(dir string) {
	m := wpVersionRe.FindSubmatch(d.read(path.Join(dir, "wp-includes/version.php"), 64<<10, false))
	if m == nil {
		return
	}
	d.add(Component{Eco: EcoWP, Name: "wordpress", Title: "WordPress", Version: string(m[1]), Path: dir, App: true})
	for _, k := range []struct{ sub, eco string }{{"plugins", EcoPlugin}, {"themes", EcoTheme}} {
		base := path.Join(dir, "wp-content", k.sub)
		for _, e := range d.list(base) {
			p := path.Join(base, e.Name())
			slug := e.Name()
			var heads []string
			switch {
			case e.IsDir() && k.eco == EcoTheme:
				if d.exists(p + "/style.css") {
					heads = []string{p + "/style.css"}
				}
			case e.IsDir():
				for _, f := range d.list(p) {
					if f.Type().IsRegular() && strings.HasSuffix(f.Name(), ".php") {
						heads = append(heads, path.Join(p, f.Name()))
					}
				}
			case k.eco == EcoPlugin && e.Type().IsRegular() && strings.HasSuffix(slug, ".php"):
				slug = strings.TrimSuffix(slug, ".php")
				heads = []string{p}
			}
			if !slugRe.MatchString(slug) {
				continue
			}
			for _, h := range heads {
				b := d.read(h, 8<<10, false)
				name, ver := headerName.FindSubmatch(b), headerVer.FindSubmatch(b)
				if name == nil || ver == nil {
					continue
				}
				d.add(Component{Eco: k.eco, Name: strings.ToLower(slug), Title: truncate(string(name[1]), 80), Version: string(ver[1]), Path: p, App: true})
				break
			}
		}
	}
}

func truncate(s string, n int) string {
	if r := []rune(strings.ToValidUTF8(s, "")); len(r) > n {
		return string(r[:n]) + "…"
	}
	return strings.ToValidUTF8(s, "")
}

func (d *detector) list(p string) []fs.DirEntry {
	l, err := fs.ReadDir(d.root.FS(), p)
	if err != nil {
		d.fail(p, err)
	}
	return l
}

func (d *detector) decode(p string, v any) bool {
	b := d.read(p, maxFile, true)
	if b == nil {
		return false
	}
	if err := json.Unmarshal(b, v); err != nil {
		d.fail(p, err)
		return false
	}
	return true
}

type composerPkg struct{ Name, Version string }

func (d *detector) composerInstalled(p string) {
	var f struct {
		Packages []composerPkg
		Dev      []string `json:"dev-package-names"`
	}
	b := d.read(p, maxFile, true)
	if b == nil {
		return
	}
	// Composer 1 wrote the bare list.
	if json.Unmarshal(b, &f) != nil && json.Unmarshal(b, &f.Packages) != nil {
		d.fail(p, errors.New("format necunoscut"))
		return
	}
	// Development tools matter only where visitors can open them, as with
	// the much attacked eval-stdin.php of PHPUnit.
	public := strings.HasPrefix(p, "public_html/")
	for _, k := range f.Packages {
		if public || !slices.Contains(f.Dev, k.Name) {
			d.add(Component{Eco: EcoPHP, Name: k.Name, Version: k.Version, Path: path.Dir(path.Dir(p))})
		}
	}
}

func (d *detector) composerLock(p string) {
	var f struct{ Packages []composerPkg }
	if d.decode(p, &f) {
		for _, k := range f.Packages {
			d.add(Component{Eco: EcoPHP, Name: k.Name, Version: k.Version, Path: p})
		}
	}
}

type npmDep struct {
	Version      string
	Dev          bool
	Link         bool
	Name         string
	Dependencies map[string]npmDep
}

func (d *detector) npmLock(p string) {
	var f struct {
		Packages     map[string]npmDep
		Dependencies map[string]npmDep
	}
	if !d.decode(p, &f) {
		return
	}
	for _, k := range sorted(f.Packages) {
		v := f.Packages[k]
		i := strings.LastIndex(k, "node_modules/")
		if i < 0 || v.Dev || v.Link {
			continue // the project itself, a workspace or a build tool
		}
		name := k[i+len("node_modules/"):]
		if v.Name != "" {
			name = v.Name // installed under an alias
		}
		d.add(Component{Eco: EcoNPM, Name: name, Version: v.Version, Path: p})
	}
	if f.Packages == nil {
		d.npmOld(p, f.Dependencies, 0)
	}
}

func (d *detector) npmOld(p string, deps map[string]npmDep, depth int) {
	if depth > 20 {
		return
	}
	for _, k := range sorted(deps) {
		if v := deps[k]; !v.Dev {
			d.add(Component{Eco: EcoNPM, Name: k, Version: v.Version, Path: p})
			d.npmOld(p, v.Dependencies, depth+1)
		}
	}
}

func sorted[V any](m map[string]V) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

func (d *detector) lines(p string, f func(string)) {
	s := bufio.NewScanner(bytes.NewReader(d.read(p, maxFile, true)))
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		f(s.Text())
	}
	if s.Err() != nil {
		d.fail(p, s.Err())
	}
}

var (
	yarnKeyRe = regexp.MustCompile(`^"?((?:@[^/@"]+/)?[^@"/]+)@`)
	yarnVerRe = regexp.MustCompile(`^\s+version:? "?([^"\s]+)"?$`)
	pnpmRe    = regexp.MustCompile(`^  '?/?((?:@[^/@']+/)?[^@/']+)[@/]([0-9][^:'(_]*)[^:]*:`)
	reqRe     = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;,#\\]+)\s*(?:$|[;#\\\s])`)
	pyNameRe  = regexp.MustCompile(`[-_.]+`)
	distRe    = regexp.MustCompile(`^(.+)-([^-]+)\.dist-info$`)
)

func (d *detector) yarnLock(p string) {
	name := ""
	d.lines(p, func(l string) {
		if l != "" && l[0] != ' ' && l[0] != '#' {
			name = ""
			if m := yarnKeyRe.FindStringSubmatch(l); m != nil && !strings.Contains(l, "@workspace:") {
				name = m[1]
			}
		} else if m := yarnVerRe.FindStringSubmatch(l); m != nil && name != "" {
			d.add(Component{Eco: EcoNPM, Name: name, Version: m[1], Path: p})
			name = ""
		}
	})
}

func (d *detector) pnpmLock(p string) {
	in := false
	d.lines(p, func(l string) {
		if l != "" && l[0] != ' ' {
			in = l == "packages:"
		} else if m := pnpmRe.FindStringSubmatch(l); in && m != nil {
			d.add(Component{Eco: EcoNPM, Name: m[1], Version: m[2], Path: p})
		}
	})
}

func (d *detector) cargoLock(p string) {
	name, ver := "", ""
	val := func(l string) string { _, v, _ := strings.Cut(l, "="); return strings.Trim(v, ` "`) }
	d.lines(p, func(l string) {
		switch {
		case l == "[[package]]":
			name, ver = "", ""
		case strings.HasPrefix(l, "name ="):
			name = val(l)
		case strings.HasPrefix(l, "version ="):
			ver = val(l)
		case strings.HasPrefix(l, "source =") && strings.Contains(l, "registry"):
			d.add(Component{Eco: EcoCrates, Name: name, Version: ver, Path: p})
		}
	})
}

// python joins what is installed with what requirements.txt pins. A pin wins:
// it is what the next start installs, and a paused site is not started.
func (d *detector) python() {
	type pkg struct{ ver, path string }
	pins := map[string]pkg{}
	for _, p := range d.reqs {
		d.lines(p, func(l string) {
			if m := reqRe.FindStringSubmatch(l); m != nil {
				pins[pyName(m[1])] = pkg{m[2], p}
			}
		})
	}
	if d.exists("venv/lib") {
		for _, v := range d.list("venv/lib") {
			sp := path.Join("venv/lib", v.Name(), "site-packages")
			if !d.exists(sp) {
				continue
			}
			for _, e := range d.list(sp) {
				if m := distRe.FindStringSubmatch(e.Name()); m != nil {
					if n := pyName(m[1]); pins[n].ver == "" {
						pins[n] = pkg{m[2], sp}
					}
				}
			}
		}
	}
	for _, n := range sorted(pins) {
		d.add(Component{Eco: EcoPyPI, Name: n, Version: pins[n].ver, Path: pins[n].path})
	}
}

func pyName(n string) string { return strings.ToLower(pyNameRe.ReplaceAllString(n, "-")) }
