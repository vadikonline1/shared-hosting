// Package phpext gives every PHP site its own set of extensions and its own
// php.ini values.
//
// PHP reads extra .ini files from one directory, which PHP_INI_SCAN_DIR can
// replace. The panel writes such a directory for each site: the extension
// files of the site's PHP version that the site has on, then the server's
// default php.ini values, then the site's own. OLS starts the site's lsphp
// with that variable; cron jobs and the web terminal use it too.
package phpext

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Ext is one extension of an installed PHP version.
type Ext struct {
	Key     string // lower case, as in deltas: "pdo_mysql"
	Name    string // as PHP names it
	Version string
	Builtin bool // compiled into PHP: always on
	Default bool // on for sites that did not choose
	// Requires are the other switchable extensions it cannot load without.
	Requires []string

	file string // name of its .ini file; the number in front orders loading
	body string
}

// PHP is what one installed version offers.
type PHP struct {
	Bin  string // the php command line binary
	Exts []Ext  // sorted by key
	// INI holds every known directive and its value in the server's php.ini.
	INI map[string]string

	base  map[string]string // .ini files that only hold settings
	names map[string]string // key -> loaded name, known only when it loads
}

// optional extensions are installed for the sites that want them, and stay
// off otherwise: rarely needed, or with a cost for every request.
var optional = map[string]bool{
	"apcu": true, "dba": true, "enchant": true, "ffi": true, "imap": true, "ioncube": true, "ldap": true, "mailparse": true,
	"memcached": true, "msgpack": true, "odbc": true, "pdo_dblib": true, "pdo_odbc": true, "pspell": true, "snmp": true,
	"tidy": true, "xdebug": true, "pcov": true, "spx": true,
}

// AdminOnly extensions get around disable_functions and open_basedir.
var AdminOnly = map[string]bool{"ffi": true}

var (
	extLine = regexp.MustCompile(`(?mi)^[ \t]*(?:zend_)?extension[ \t]*=[ \t]*["']?([^\s"';]+)`)
	keyRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
	fileRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*\.ini$`)
)

// zendExts load with zend_extension when no package file says how.
var zendExts = map[string]bool{"opcache": true, "ioncube": true, "xdebug": true}

func keyOf(so string) string {
	k := strings.ToLower(strings.TrimSuffix(filepath.Base(so), ".so"))
	if strings.HasPrefix(k, "ioncube_loader") {
		return "ioncube"
	}
	return k
}

func keyOfName(name string) string {
	switch k := strings.ToLower(name); k {
	case "zend opcache":
		return "opcache"
	case "ioncube loader", "the ioncube php loader":
		return "ioncube"
	default:
		return k
	}
}

const probeBase = `$o="";
foreach(get_loaded_extensions() as $e){$o.="@@b\t".rawurlencode($e)."\n";}
$o.="@@d\t".rawurlencode(ini_get("extension_dir"))."\n@@s\t".rawurlencode(PHP_CONFIG_FILE_SCAN_DIR)."\n@@z\t\n"; echo "\n".$o;`

// The command line PHP replaces three values with its own: the web ones come
// from php.ini.
const probeFull = `$o="";
foreach(array_unique(array_merge(get_loaded_extensions(),get_loaded_extensions(true))) as $e){
if(!extension_loaded($e)){continue;}
$r=new ReflectionExtension($e);$q=[];
foreach($r->getDependencies() as $n=>$t){if(strpos($t,"Required")===0){$q[]=$n;}}
$o.="@@e\t".rawurlencode($e)."\t".rawurlencode((string)$r->getVersion())."\t".rawurlencode(implode(",",$q))."\n";}
foreach(ini_get_all(null,false) as $k=>$v){$o.="@@i\t".rawurlencode($k)."\t".rawurlencode((string)$v)."\n";}
$c=($f=php_ini_loaded_file())?@parse_ini_file($f,false,INI_SCANNER_RAW):[];
foreach(["max_execution_time"=>"30","max_input_time"=>"-1","display_errors"=>"1"] as $k=>$v){
if(is_array($c)&&isset($c[$k])){$v=$c[$k];}$o.="@@i\t$k\t".rawurlencode((string)$v)."\n";}
$o.="@@z\t\n"; echo "\n".$o;`

// runPHP runs PHP code with no request and no php.ini values that could turn
// messages into output; it returns the "@@" records.
func runPHP(bin string, env []string, args ...string) ([][]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}, env...)
	cmd.Dir = "/"
	out, err := cmd.Output()
	var recs [][]string
	done := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "@@")
		if !ok {
			continue
		}
		f := strings.Split(rest, "\t")
		for i := range f {
			if v, err := url.PathUnescape(f[i]); err == nil {
				f[i] = v
			}
		}
		if f[0] == "z" {
			done = true
		}
		recs = append(recs, f)
	}
	if !done {
		if err == nil {
			err = errors.New("răspuns incomplet")
		}
		return nil, fmt.Errorf("%s: %w", bin, err)
	}
	return recs, nil // a crash while shutting down does not matter here
}

var quiet = []string{"-d", "display_errors=0", "-d", "display_startup_errors=0", "-d", "log_errors=0", "-d", "opcache.enable_cli=0", "-d", "disable_functions="}

type cached struct {
	stamp string
	php   *PHP
	err   error
}

var (
	cacheMu sync.Mutex
	cache   = map[string]cached{}
	dirsOf  = map[string][2]string{} // binary -> extension dir, scan dir
)

func stamp(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%d.%d;", fi.ModTime().UnixNano(), fi.Size())
		} else {
			b.WriteString("-;")
		}
	}
	return b.String()
}

// Discover asks the PHP next to an lsphp binary what it offers. The answer
// is kept until its files change (a package was installed or updated).
func Discover(lsphp string) (*PHP, error) {
	bin := filepath.Join(filepath.Dir(lsphp), "php")
	cacheMu.Lock()
	defer cacheMu.Unlock()
	d := dirsOf[bin]
	if c, ok := cache[bin]; ok && c.stamp == stamp(bin, d[0], d[1]) {
		return c.php, c.err
	}
	p, dirs, err := discover(bin)
	dirsOf[bin] = dirs
	cache[bin] = cached{stamp(bin, dirs[0], dirs[1]), p, err}
	return p, err
}

func discover(bin string) (*PHP, [2]string, error) {
	var dirs [2]string
	recs, err := runPHP(bin, nil, "-n", "-d", "display_errors=0", "-r", probeBase)
	if err != nil {
		return nil, dirs, err
	}
	builtin := map[string]string{}
	for _, r := range recs {
		if len(r) < 2 {
			continue
		}
		switch r[0] {
		case "b":
			builtin[keyOfName(r[1])] = r[1]
		case "d":
			dirs[0] = r[1]
		case "s":
			dirs[1] = strings.TrimSuffix(r[1], "/")
		}
	}
	if dirs[1] == "" {
		return nil, dirs, fmt.Errorf("%s nu citește un director cu fișiere .ini", bin)
	}
	p := &PHP{Bin: bin, INI: map[string]string{}, base: map[string]string{}, names: map[string]string{}}
	shared := map[string]*Ext{}
	entries, err := os.ReadDir(dirs[1])
	if err != nil {
		return nil, dirs, err
	}
	for _, e := range entries {
		if !fileRe.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dirs[1], e.Name()))
		if err != nil {
			return nil, dirs, err
		}
		m := extLine.FindSubmatch(b)
		if m == nil {
			p.base[e.Name()] = string(b)
			continue
		}
		so, k := string(m[1]), keyOf(string(m[1]))
		if !strings.Contains(so, "/") {
			so = filepath.Join(dirs[0], strings.TrimSuffix(so, ".so")+".so")
		}
		if _, err := os.Stat(so); err != nil || !keyRe.MatchString(k) || shared[k] != nil {
			continue // left behind by a removed package
		}
		if _, ok := builtin[k]; ok {
			continue
		}
		shared[k] = &Ext{Key: k, Name: k, Default: !optional[k], file: e.Name(), body: string(b)}
	}
	sos, _ := filepath.Glob(filepath.Join(dirs[0], "*.so"))
	for _, so := range sos {
		k := keyOf(so)
		if _, ok := builtin[k]; ok || shared[k] != nil || !keyRe.MatchString(k) {
			continue
		}
		file, dir := "60-"+k+".ini", "extension"
		if zendExts[k] {
			dir = "zend_extension"
			if k == "ioncube" {
				file = "01-ioncube.ini" // it insists on being first
			}
		}
		shared[k] = &Ext{Key: k, Name: k, file: file, body: dir + "=" + filepath.Base(so) + "\n"}
	}

	type info struct {
		name, version string
		requires      []string
	}
	infos := map[string]info{}
	if recs, err = runPHP(bin, nil, append(slices.Clone(quiet), "-r", probeFull)...); err == nil {
		for _, r := range recs {
			switch {
			case r[0] == "e" && len(r) == 4:
				infos[keyOfName(r[1])] = info{r[1], r[2], strings.Split(r[3], ",")}
			case r[0] == "i" && len(r) == 3:
				p.INI[r[1]] = r[2]
			}
		}
	}
	for k, name := range builtin {
		p.Exts = append(p.Exts, Ext{Key: k, Name: name, Version: infos[k].version, Builtin: true, Default: true})
	}
	for k, e := range shared {
		if in, ok := infos[k]; ok {
			e.Name, e.Version = in.name, strings.TrimPrefix(in.version, "mysqlnd ")
			p.names[k] = in.name
			for _, q := range in.requires {
				if q = keyOfName(q); q != k && shared[q] != nil {
					e.Requires = append(e.Requires, q)
				}
			}
		}
		p.Exts = append(p.Exts, *e)
	}
	sort.Slice(p.Exts, func(i, j int) bool { return p.Exts[i].Key < p.Exts[j].Key })
	return p, dirs, nil
}

// Ext returns a switchable extension, nil when there is none by that key.
func (p *PHP) Ext(key string) *Ext {
	for i := range p.Exts {
		if p.Exts[i].Key == key && !p.Exts[i].Builtin {
			return &p.Exts[i]
		}
	}
	return nil
}

// Delta is what somebody changed from the defaults: key -> on.
type Delta map[string]bool

// ParseDelta reads "+apcu,-redis"; anything malformed is ignored.
func ParseDelta(s string) Delta {
	d := Delta{}
	for _, f := range strings.Split(s, ",") {
		if len(f) > 1 && (f[0] == '+' || f[0] == '-') && keyRe.MatchString(f[1:]) {
			d[f[1:]] = f[0] == '+'
		}
	}
	return d
}

func (d Delta) String() string {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if d[k] {
			keys[i] = "+" + k
		} else {
			keys[i] = "-" + k
		}
	}
	return strings.Join(keys, ",")
}

// Enabled applies the deltas in order to the defaults, and adds whatever the
// result cannot load without.
func (p *PHP) Enabled(deltas ...Delta) map[string]bool {
	on := map[string]bool{}
	for _, e := range p.Exts {
		if e.Builtin {
			continue
		}
		v := e.Default
		for _, d := range deltas {
			if x, ok := d[e.Key]; ok {
				v = x
			}
		}
		if v {
			on[e.Key] = true
		}
	}
	p.close(on)
	return on
}

func (p *PHP) close(on map[string]bool) {
	for again := true; again; {
		again = false
		for _, e := range p.Exts {
			if !on[e.Key] {
				continue
			}
			for _, q := range e.Requires {
				if !on[q] {
					on[q], again = true, true
				}
			}
		}
	}
}

// Change turns a full choice (want) into the delta to store over what is
// under it (the defaults, or the defaults with the server's delta). was is
// the choice until now, old its delta: entries about extensions this version
// does not have are kept. It refuses to leave out what another one needs.
func (p *PHP) Change(want map[string]bool, was map[string]bool, old Delta, under ...Delta) (Delta, error) {
	for _, e := range p.Exts {
		if e.Builtin || !want[e.Key] {
			continue
		}
		for _, q := range e.Requires {
			if !want[q] && was[q] {
				return nil, fmt.Errorf("%s are nevoie de %s: dezactivează-le împreună", e.Key, q)
			}
		}
	}
	full := map[string]bool{}
	for k, v := range want {
		if v && p.Ext(k) != nil {
			full[k] = true
		}
	}
	p.close(full)
	base := p.Enabled(under...)
	d := Delta{}
	for k, v := range old {
		if p.Ext(k) == nil {
			d[k] = v
		}
	}
	for _, e := range p.Exts {
		if !e.Builtin && full[e.Key] != base[e.Key] {
			d[e.Key] = full[e.Key]
		}
	}
	return d, nil
}

// extFiles are the .ini files that load a set of extensions.
func (p *PHP) extFiles(on map[string]bool) map[string]string {
	out := map[string]string{}
	for n, b := range p.base {
		out[n] = b
	}
	for _, e := range p.Exts {
		if on[e.Key] && !e.Builtin {
			out[e.file] = e.body
		}
	}
	return out
}

// Test starts PHP with exactly these extensions and reports the ones that do
// not load. No php.ini value of a site takes part: this runs as the panel.
func (p *PHP) Test(on map[string]bool) error {
	dir, err := os.MkdirTemp("", "hpanel-php-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if _, err := write(dir, p.extFiles(on)); err != nil {
		return err
	}
	recs, err := runPHP(p.Bin, []string{"PHP_INI_SCAN_DIR=" + dir}, append(slices.Clone(quiet), "-r", probeFull)...)
	if err != nil {
		return fmt.Errorf("PHP nu pornește cu aceste extensii: %w", err)
	}
	loaded := map[string]bool{}
	for _, r := range recs {
		if r[0] == "e" && len(r) > 1 {
			loaded[r[1]] = true
		}
	}
	var bad []string
	for _, e := range p.Exts {
		if n := p.names[e.Key]; on[e.Key] && n != "" && !loaded[n] {
			bad = append(bad, e.Key)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("extensii care nu se încarcă în această combinație: %s", strings.Join(bad, ", "))
	}
	return nil
}

// Dir is a written configuration directory.
type Dir struct {
	Path string // value of PHP_INI_SCAN_DIR
	Hash string // changes with the content
}

// File names of the php.ini values; PHP reads the files in byte order, so
// these come after every extension.
const (
	defaultFile = "zz-1-server.ini"
	siteFile    = "zz-2-site.ini"
	binFile     = "bin" // next to conf.d: which PHP the files are for
)

// Write puts a site's configuration in root/<name>/conf.d.
func (p *PHP) Write(root, name string, on map[string]bool, server, site Values) (Dir, error) {
	files := p.extFiles(on)
	if len(server) > 0 {
		files[defaultFile] = "; hpanel: valorile implicite ale serverului\n" + server.INI()
	}
	if len(site) > 0 {
		files[siteFile] = "; hpanel: valorile site-ului\n" + site.INI()
	}
	top := filepath.Join(root, name)
	d := Dir{Path: filepath.Join(top, "conf.d")}
	if err := mkdir(top); err != nil {
		return d, err
	}
	if err := mkdir(d.Path); err != nil {
		return d, err
	}
	var err error
	if d.Hash, err = write(d.Path, files); err != nil {
		return d, err
	}
	return d, writeFile(filepath.Join(top, binFile), []byte(filepath.Dir(p.Bin)+"\n"))
}

// WriteWeb puts a PHP file that the web PHP of a site runs in its own
// directory, next to conf.d.
func WriteWeb(dir, file, text string) error {
	if err := mkdir(dir); err != nil {
		return err
	}
	if b, err := os.ReadFile(file); err == nil && string(b) == text {
		return nil
	}
	return writeFile(file, []byte(text))
}

func mkdir(p string) error {
	if err := os.Mkdir(p, 0o755); err != nil && !os.IsExist(err) {
		return err
	}
	return os.Chmod(p, 0o755) // whatever the umask: the site's user reads it
}

// write makes dir hold exactly these files and returns their hash.
func write(dir string, files map[string]string) (string, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%s\x00", n, files[n])
		p := filepath.Join(dir, n)
		if b, err := os.ReadFile(p); err == nil && string(b) == files[n] {
			continue
		}
		if err := writeFile(p, []byte(files[n])); err != nil {
			return "", err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if _, ok := files[e.Name()]; !ok {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return "", err
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Prune removes the directories of sites that are gone.
func Prune(root string, keep map[string]bool) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !keep[e.Name()] {
			err = errors.Join(err, os.RemoveAll(filepath.Join(root, e.Name())))
		}
	}
	return err
}

// Root is where install.sh makes the panel's PHP configuration directory.
const Root = "/srv/hpanel-php"

var (
	binDirRe  = regexp.MustCompile(`^/usr/local/lsws/lsphp[0-9]+/bin$`)
	scanDirRe = regexp.MustCompile(`^` + regexp.QuoteMeta(Root) + `/[a-z0-9_]+/conf\.d$`)
)

// ScanDirOK accepts only a directory the panel writes, for cron jobs.
func ScanDirOK(p string) bool { return scanDirRe.MatchString(p) }

// ForUser returns the PHP directory and PHP_INI_SCAN_DIR of a site by its
// Linux user ("" when it has none), for the web terminal.
func ForUser(name string) (bin, scan string) {
	scan = filepath.Join(Root, name, "conf.d")
	b, err := os.ReadFile(filepath.Join(Root, name, binFile))
	bin = strings.TrimSpace(string(b))
	if err != nil || !binDirRe.MatchString(bin) || !ScanDirOK(scan) {
		return "", ""
	}
	return bin, scan
}
