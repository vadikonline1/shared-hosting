package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/phpext"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Laravel projects: found in a domain's directory, then set up so that
// visitors reach only their public/ directory. What runs the project's own
// code (Composer, artisan) runs as the site's Linux user, in the closed
// session of the web terminal; the panel only edits files.

// LaravelRun is a site's last Laravel operation, kept as a setting.
type LaravelRun struct {
	Domain  string    `json:"domain"`
	Host    string    `json:"host"`
	Op      string    `json:"op"`
	Running bool      `json:"running"`
	Step    string    `json:"step"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended"`
	Error   string    `json:"error,omitempty"`

	Output   string   `json:"output,omitempty"` // the end of what the commands printed
	DB       string   `json:"db,omitempty"`     // a database made by this run
	Import   string   `json:"import,omitempty"` // the SQLite file whose data is moved there
	Moved    string   `json:"moved,omitempty"`  // how much was moved
	Checked  string   `json:"checked,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// LaravelOp is something that can be done to a project that is set up.
type LaravelOp struct {
	Key, Name, Help, Icon string
	Confirm               string
	script                string // runs in the project's directory
}

// The link is absolute: after the project was moved it leads nowhere.
const artisanLink = "[ -e public/storage ] || { rm -f public/storage; php artisan storage:link --no-ansi; }\n"

// LaravelOps are the commands offered as buttons.
var LaravelOps = []LaravelOp{
	{Key: "migrate", Name: "Rulează migrările", Help: "php artisan migrate --force", Icon: "database", script: "php artisan migrate --force --no-ansi",
		Confirm: "Rulezi migrările? Ele schimbă structura bazei de date: fă întâi un backup dacă nu ai unul recent."},
	{Key: "composer", Name: "Instalează pachetele", Help: "composer install --no-dev", Icon: "download"},
	{Key: "optimize", Name: "Optimizează", Help: "php artisan optimize", Icon: "zap", script: "php artisan optimize --no-ansi"},
	{Key: "clear", Name: "Golește cache-urile", Help: "php artisan optimize:clear", Icon: "refresh", script: "php artisan optimize:clear --no-ansi"},
	{Key: "link", Name: "Leagă storage", Help: "php artisan storage:link", Icon: "folder", script: artisanLink},
	{Key: "queue", Name: "Repornește coada", Help: "php artisan queue:restart", Icon: "play", script: "php artisan queue:restart --no-ansi"},
	{Key: "down", Name: "Pornește mentenanța", Help: "php artisan down", Icon: "stop", script: "php artisan down --no-ansi",
		Confirm: "Vizitatorii vor vedea pagina de mentenanță. Continui?"},
	{Key: "up", Name: "Oprește mentenanța", Help: "php artisan up", Icon: "check-circle", script: "php artisan up --no-ansi"},
}

// Title names an operation in messages.
func (r *LaravelRun) Title() string {
	switch r.Op {
	case "install":
		return "Instalarea Laravel"
	case "setup":
		return "Configurarea Laravel"
	}
	for _, o := range LaravelOps {
		if o.Key == r.Op {
			return o.Name
		}
	}
	return r.Op
}

var laravelRuns sync.Map // site id -> true while an operation runs

func laravelKey(id int64) string    { return fmt.Sprintf("laravel:%d", id) }
func laravelGitKey(id int64) string { return fmt.Sprintf("laravel-git:%d", id) }

// LaravelOff says why the panel can't work with Laravel projects on this
// site ("" = it can).
func (m *Manager) LaravelOff(site *store.Site) string {
	switch {
	case site.Kind != "php":
		return "Laravel merge doar în site-uri PHP."
	case m.SiteDB == nil:
		return "Laravel are nevoie de MariaDB, care nu e pornit."
	case m.RunSite == nil || m.Composer == nil:
		return "Comenzile Laravel cer câte un utilizator Linux pe site (instalare fără --shared-sites-user)."
	}
	if m.RunSiteOff != nil {
		return m.RunSiteOff()
	}
	return ""
}

// LaravelRun returns the last operation on a site, or nil.
func (m *Manager) LaravelRun(site *store.Site) *LaravelRun {
	var r LaravelRun
	if json.Unmarshal([]byte(m.Store.Setting(laravelKey(site.ID))), &r) != nil || r.Domain != site.Domain {
		return nil
	}
	if _, on := laravelRuns.Load(site.ID); r.Running && !on {
		r.Running = false
		r.Error = "operația a fost întreruptă de repornirea panoului (pasul: " + r.Step + "). Pornește-o din nou."
	}
	return &r
}

// LaravelProject is a project found in a domain's directory.
type LaravelProject struct {
	*laravel.Project
	On      bool     // it is served
	PHPOK   bool     // the site's PHP version is accepted
	Missing []string // extensions this PHP does not have
	Enable  []string // extensions that are off
	DBOK    bool     // its database answers
	DBErr   string
	// NewDB: a database made here is the sensible choice.
	NewDB  bool
	SQLite *laravel.SQLite
	// Data: SQLite databases whose rows can go in a new MariaDB database.
	Data        []string
	Sched, Work bool // cron jobs
}

// LaravelHost is a domain of a site as the Laravel page shows it.
type LaravelHost struct {
	HostInfo
	Projects []LaravelProject
	// Fresh: nothing but the welcome page, so Laravel can be installed.
	Fresh bool
	// Lost: the directory that is served has no project any more.
	Lost bool
}

// LaravelHosts looks for projects in every domain of a site.
func (m *Manager) LaravelHosts(ctx context.Context, site *store.Site) []LaravelHost {
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil
	}
	defer fm.Close()
	jobs, _ := m.Store.CronJobs(site.ID)
	var out []LaravelHost
	for _, h := range m.Hosts(site) {
		x := LaravelHost{HostInfo: h, Lost: h.WebDir != ""}
		for _, p := range m.ownLaravel(site, h.Dir, laravel.Find(fm, h.Dir)) {
			v := LaravelProject{Project: p, On: h.WebDir == p.WebDir(), PHPOK: laravel.AllowsPHP(p.PHP, site.PHPVersion)}
			if v.On {
				x.Lost = false
			}
			v.Enable, v.Missing = m.laravelExts(site, p)
			err := m.laravelDB(ctx, p.DB)
			v.DBOK = err == nil
			if err != nil {
				v.DBErr = err.Error()
			}
			v.NewDB = !p.Env || p.DB.Driver == "" || p.DB.MySQL() && p.DB.Local() && !v.DBOK
			if src, err := fm.ReadText(p.Dir + "/.env"); err == nil {
				v.SQLite = laravel.SQLiteOf(fm, m.OLS.SiteRoot(site.Domain), p.Dir, laravel.ParseEnv(src))
			}
			if v.SQLite != nil {
				v.NewDB = v.SQLite.Missing // nothing to lose by choosing MariaDB
			}
			if !p.DB.MySQL() || !v.DBOK {
				v.Data = laravel.FindSQLite(fm, m.OLS.SiteRoot(site.Domain), p.Dir)
				v.NewDB = v.NewDB || len(v.Data) > 0 && !v.On // the page offers to move them
			}
			for _, j := range jobs {
				v.Sched = v.Sched || j.Enabled && j.Command == laravelCron(p.Dir, "schedule")
				v.Work = v.Work || j.Enabled && j.Command == laravelCron(p.Dir, "queue")
			}
			x.Projects = append(x.Projects, v)
		}
		x.Fresh = len(x.Projects) == 0 && !h.WordPress && m.freshHost(site, fm, h.Host, h.Dir) == nil
		out = append(out, x)
	}
	return out
}

// LaravelFound names the domains with a project that is not served from its
// public/ directory yet.
func (m *Manager) LaravelFound(site *store.Site) (out []string) {
	if site.Kind != "php" {
		return nil
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil
	}
	defer fm.Close()
	hosts, _ := m.Store.SiteHosts(site.ID)
	look := func(host, dir, web string) {
		if web == "" && len(m.ownLaravel(site, dir, laravel.Find(fm, dir))) > 0 {
			out = append(out, host)
		}
	}
	look(site.Domain, site.DocRoot(), site.WebDir)
	for _, h := range hosts {
		look(h.Host, h.DocRoot(), h.WebDir)
	}
	return out
}

// laravelExts splits the extensions that a project lacks into those that can
// be turned on and those that this PHP does not have.
func (m *Manager) laravelExts(site *store.Site, p *laravel.Project) (enable, missing []string) {
	php, err := m.php(site.PHPVersion)
	if err != nil {
		return nil, nil // not known here: Composer checks them too
	}
	def, _ := m.phpDefaults()
	on := php.Enabled(def, phpext.ParseDelta(site.PHPExt))
	have := map[string]bool{}
	for _, e := range php.Exts {
		have[e.Key] = true
		if e.Builtin {
			on[e.Key] = true
		}
	}
	for _, x := range p.NeededExts() {
		switch {
		case on[x], x == "hash" || x == "filter" || x == "session" || x == "pdo" || x == "json" || x == "pcre" || x == "zend-opcache":
			// Parts of every PHP, which some builds do not list.
		case have[x]:
			enable = append(enable, x)
		default:
			missing = append(missing, x)
		}
	}
	return enable, missing
}

// laravelDB connects with a project's settings; only this server's MariaDB
// is tried.
func (m *Manager) laravelDB(ctx context.Context, d laravel.DB) error {
	switch {
	case !d.MySQL() || !d.Local():
		return nil
	case d.Name == "" || d.User == "":
		return errors.New("în .env lipsesc numele bazei sau utilizatorul")
	case m.SiteDB == nil:
		return errors.New("MariaDB nu e pornit")
	}
	db, err := m.SiteDB(d.Name, d.User, d.Password)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return db.PingContext(ctx)
}

// freshHost checks that a domain has nothing that an install would mix with
// or replace.
func (m *Manager) freshHost(site *store.Site, fm *files.FM, host, dir string) error {
	ents, err := fm.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	ok := map[string]bool{".well-known": true}
	if dir == files.PublicDir {
		hosts, err := m.Store.SiteHosts(site.ID)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			ok[h.Host] = true
		}
	}
	if host == site.Domain {
		keys, _ := m.Store.SiteKeys(site.ID)
		for _, k := range keys {
			ok[k.Name] = ok[k.Name] || k.Kind == "file"
		}
	}
	for _, e := range ents {
		if ok[e.Name()] {
			continue
		}
		if e.Name() == "index.html" {
			if b, err := fm.ReadText(dir + "/index.html"); err == nil && b == welcomePage(host) {
				continue
			}
		}
		return fmt.Errorf("%s are deja fișiere (%s): golește-l întâi din tab-ul Domenii", host, e.Name())
	}
	return nil
}

// LaravelOpts is what the setup form chooses.
type LaravelOpts struct {
	Sub     string // the project's directory in the domain's ("" = itself)
	NewDB   bool
	Migrate bool
	Import  string // the SQLite file whose data goes in the new database
}

type laravelJob struct {
	m    *Manager
	site *store.Site
	t    wpTarget
	host int64 // 0 = the site's own domain
	fm   *files.FM
	run  *LaravelRun
	out  *tailWriter
	tmp  string // the job's own directory, with Composer
}

// StartLaravel begins an operation on one of a site's domains in the
// background: "install", "setup" or one of LaravelOps.
func (m *Manager) StartLaravel(siteID int64, host, op string, o LaravelOpts) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if off := m.LaravelOff(site); off != "" {
		return errors.New(off)
	}
	if site.CMSStatus == "installing" {
		return errors.New("WordPress se instalează acum: încearcă după ce se termină")
	}
	t, err := m.wpTarget(site, host, false)
	if err != nil {
		return err
	}
	j := &laravelJob{m: m, site: site, t: t, out: &tailWriter{}}
	web := site.WebDir
	if host != site.Domain {
		hosts, err := m.Store.SiteHosts(siteID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(hosts, func(h store.SiteHost) bool { return h.Host == host })
		if i < 0 {
			return store.ErrNotFound
		}
		j.host, web = hosts[i].ID, hosts[i].WebDir
	}
	var work func(context.Context) error
	switch op {
	case "install":
		if !laravel.AllowsPHP(">=8.2", site.PHPVersion) {
			return fmt.Errorf("versiunile Laravel cu suport cer PHP 8.2 sau mai nou, iar site-ul folosește PHP %s: schimb-o în tab-ul PHP", site.PHPVersion)
		}
		work = j.install
	case "setup":
		if !laravel.ValidWebDir(path.Join(o.Sub, laravel.PublicDir)) {
			return errors.New("director invalid")
		}
		work = func(ctx context.Context) error { return j.setup(ctx, o) }
	default:
		i := slices.IndexFunc(LaravelOps, func(x LaravelOp) bool { return x.Key == op })
		if i < 0 {
			return errors.New("operație necunoscută")
		}
		if !laravel.ValidWebDir(web) {
			return errors.New("proiectul Laravel nu e configurat încă")
		}
		x := LaravelOps[i]
		work = func(ctx context.Context) error { return j.action(ctx, path.Join(t.pub, path.Dir(web)), x) }
	}

	mu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return errors.New("un import, un deploy sau altă operație rulează deja pentru acest site")
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		mu.(*sync.Mutex).Unlock()
		return err
	}
	j.fm = fm
	j.run = &LaravelRun{Domain: site.Domain, Host: host, Op: op, Import: o.Import, Running: true, Started: time.Now()}
	laravelRuns.Store(siteID, true)
	laravelLive.Store(siteID, j.out)
	j.step("Pornire")
	go func() {
		defer mu.(*sync.Mutex).Unlock()
		defer laravelRuns.Delete(siteID)
		defer laravelLive.Delete(siteID)
		defer fm.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		err := work(ctx)
		j.clean()
		j.run.Running, j.run.Ended, j.run.Output = false, time.Now(), j.out.String()
		if err != nil {
			j.run.Error = err.Error()
			log.Printf("laravel %s %s: %v", op, host, err)
		}
		j.save()
		if m.Notify == nil || op != "install" && op != "setup" {
			return
		}
		if err != nil {
			m.Notify(j.run.Title()+" a eșuat: "+host, j.run.Error)
			return
		}
		body := "Adresa: " + t.url() + "\n"
		if j.run.DB != "" {
			body += "Baza de date: " + j.run.DB + "\n"
		}
		for _, x := range j.run.Warnings {
			body += "\nAtenție: " + x
		}
		m.Notify("Laravel e gata: "+host, body)
	}()
	return nil
}

func (j *laravelJob) save() {
	if j.run == nil {
		return // part of a deploy or an import, which has its own state
	}
	b, _ := json.Marshal(j.run)
	if err := j.m.Store.SetSetting(laravelKey(j.site.ID), string(b)); err != nil {
		log.Printf("laravel %s: %v", j.t.host, err)
	}
}

func (j *laravelJob) step(s string) {
	if j.run != nil {
		j.run.Step, j.run.Output = s, j.out.String()
		j.save()
	}
}

func (j *laravelJob) warn(format string, a ...any) {
	if j.run != nil {
		j.run.Warnings = append(j.run.Warnings, fmt.Sprintf(format, a...))
	}
}

func (j *laravelJob) clean() {
	if j.tmp != "" {
		j.m.openPrivate(j.site) // Composer's cache belongs to the site's user
		if err := j.fm.Remove(j.tmp); err != nil {
			log.Printf("%s: %s: %v", j.site.Domain, j.tmp, err)
		}
		j.tmp = ""
	}
}

// tailWriter keeps the end of the commands' output, without colours.
type tailWriter struct {
	mu sync.Mutex
	b  []byte
}

const tailSize = 16 << 10

var ansiRe = regexp.MustCompile(`\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*\x07|[()][A-Z0-9]|[=>])`)

func (t *tailWriter) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if n := len(t.b) - tailSize; n > 4096 {
		t.b = append([]byte(nil), t.b[n:]...)
	}
	return len(p), nil
}

func (t *tailWriter) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(strings.ToValidUTF8(ansiRe.ReplaceAllString(string(t.b), ""), "?"))
}

// consoleErrRe is how artisan and Composer print an exception, before the
// causes of it and the command's options.
var consoleErrRe = regexp.MustCompile(`(?m)^In \S+ line \d+:\s*\n\s*(\S.*)$`)

// lastLine is what an error message shows of the last command's output.
func (t *tailWriter) lastLine() string {
	out := t.String()
	if i := strings.LastIndex(out, "\n$ "); i >= 0 {
		out = out[i:]
	}
	if m := consoleErrRe.FindStringSubmatch(out); m != nil {
		out = m[1]
	}
	for _, l := range slices.Backward(strings.Split(out, "\n")) {
		if l = strings.Trim(l, " \t│┃╰╭─"); l != "" {
			if r := []rune(l); len(r) > 300 {
				l = string(r[:300]) + "…"
			}
			return l
		}
	}
	return ""
}

// sh runs a script in a directory of the site, as the site's user. The
// directory names were checked: they hold no quotes.
func (j *laravelJob) sh(ctx context.Context, dir, script string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	fmt.Fprintf(j.out, "$ %s\n", strings.ReplaceAll(strings.TrimSpace(script), "\n", "\n$ "))
	err := j.m.RunSite(ctx, j.site, "umask 002\nexport NO_COLOR=1 TERM=dumb COLUMNS=400\ncd '"+dir+"' || exit 1\n"+script, j.out)
	if err != nil {
		if l := j.out.lastLine(); l != "" && !strings.HasPrefix(l, "$ ") {
			err = fmt.Errorf("%w: %s", err, l)
		}
	}
	return err
}

// laravelLive is the output of the operations that run now, by site id.
var laravelLive sync.Map

// LaravelOutput is what the running operation printed until now.
func (m *Manager) LaravelOutput(siteID int64) string {
	if v, ok := laravelLive.Load(siteID); ok {
		return v.(*tailWriter).String()
	}
	return ""
}

// composer runs Composer in a directory of the site.
func (j *laravelJob) composer(ctx context.Context, dir, args, opts string) error {
	if j.tmp == "" {
		phar, err := j.m.Composer.Fetch(ctx)
		if err != nil {
			return err
		}
		tmp := fmt.Sprintf("tmp/composer-%d", time.Now().UnixNano())
		if err := j.fm.Mkdir(tmp + "/home"); err != nil {
			return err
		}
		j.tmp = tmp
		f, err := os.Open(phar)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := j.fm.Upload(tmp, "composer.phar", f); err != nil {
			return err
		}
	}
	err := j.sh(ctx, dir, `export COMPOSER_HOME="$HOME/`+j.tmp+`/home"
php "$HOME/`+j.tmp+`/composer.phar" `+args+` --no-interaction --no-ansi`+opts)
	if err != nil {
		return fmt.Errorf("Composer: %w", err)
	}
	return nil
}

// preferDist are options that only the commands that download take.
const preferDist = " --no-progress --prefer-dist"

const composerInstall = "install --no-dev --optimize-autoloader"

// dbHost is MariaDB's address as the site's PHP reaches it.
func (m *Manager) dbHost() string {
	if m.PHPDBHost == "" {
		return "localhost"
	}
	return m.PHPDBHost
}

// newSiteDB makes a database for a domain, named after the first free
// suffix. drop deletes it again, when the work it was made for failed.
func (m *Manager) newSiteDB(ctx context.Context, site *store.Site, host, base string) (d *store.Database, pass string, drop func(error) error, err error) {
	dbs, err := m.Store.Databases(site.ID)
	if err != nil {
		return nil, "", nil, err
	}
	suffix := base
	for i := 2; slices.ContainsFunc(dbs, func(d store.Database) bool { return d.Name == site.Slug+"_"+suffix }); i++ {
		suffix = fmt.Sprintf("%s%d", base, i)
	}
	d, pass, err = m.CreateDatabase(ctx, site.ID, suffix)
	if err != nil {
		return nil, "", nil, fmt.Errorf("baza de date: %w", err)
	}
	drop = func(err error) error {
		cctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if derr := m.DeleteDatabase(cctx, site.ID, d.ID); derr != nil {
			err = fmt.Errorf("%w (baza %s a rămas: șterge-o din tab-ul Baze de date)", err, d.Name)
		}
		return err
	}
	if err := m.Store.SetDatabaseHost(d.ID, host); err != nil {
		return nil, "", nil, drop(err)
	}
	return d, pass, drop, nil
}

// appURL is the address written in .env: https as soon as the domain has a
// certificate or will get one by itself.
func (j *laravelJob) appURL() string {
	if j.t.ssl || j.m.SSLAuto() {
		return "https://" + j.t.host
	}
	return "http://" + j.t.host
}

// newEnv is a production .env made from the project's example.
func (j *laravelJob) newEnv(dir string) *laravel.Env {
	src, err := j.fm.ReadText(dir + "/.env.example")
	if err != nil {
		src = "APP_NAME=Laravel\n"
	}
	e := laravel.ParseEnv(src)
	e.Set("APP_ENV", "production")
	e.Set("APP_KEY", laravel.NewKey())
	e.Set("APP_DEBUG", "false")
	e.Set("APP_URL", j.appURL())
	return e
}

// writeEnv replaces a project's .env, also when it is the link of a file
// moved to private_html. The old one is replaced as a whole: it may belong
// to the site's user.
func writeEnv(siteID int64, fm *files.FM, p, text string) error {
	smu, _ := sweepLocks.LoadOrStore(siteID, &sync.Mutex{}) // the new file looks like a secret too
	smu.(*sync.Mutex).Lock()
	defer smu.(*sync.Mutex).Unlock()
	if rel, ok := strings.CutPrefix(p, files.PublicDir+"/"); ok && fm.MovedLink(rel) {
		p = files.MovedDir + "/" + rel
	}
	tmp := fmt.Sprintf("%s.hpanel-%d", p, time.Now().UnixNano())
	f, err := fm.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = fm.Rename(tmp, p)
	}
	if err != nil {
		_ = fm.Remove(tmp)
	}
	return err
}

// makeWriteDirs runs as the site's user, who must own what PHP writes in.
func (j *laravelJob) makeWriteDirs(ctx context.Context, dir string) error {
	return j.sh(ctx, dir, "mkdir -p "+strings.Join(laravel.WriteDirs, " "))
}

func (j *laravelJob) htaccess(dir string) error {
	p := dir + "/" + laravel.PublicDir + "/.htaccess"
	if _, err := j.fm.Stat(p); errors.Is(err, fs.ErrNotExist) {
		return j.fm.WriteText(p, laravel.Htaccess)
	}
	return nil
}

func (j *laravelJob) install(ctx context.Context) (err error) {
	m, fm, pub := j.m, j.fm, j.t.pub
	if err := m.freshHost(j.site, fm, j.t.host, pub); err != nil {
		return err
	}
	j.step("Descarc Laravel și pachetele lui")
	stage := fmt.Sprintf("tmp/laravel-%d", time.Now().UnixNano())
	if err := fm.Mkdir(stage); err != nil {
		return err
	}
	defer func() {
		m.openPrivate(j.site)
		if err := fm.Remove(stage); err != nil {
			log.Printf("%s: %s: %v", j.site.Domain, stage, err)
		}
	}()
	if err := j.composer(ctx, stage, "create-project laravel/laravel app --no-dev --no-scripts", preferDist); err != nil {
		return err
	}
	m.openPrivate(j.site)
	from := stage + "/app"
	if laravel.At(fm, from) == nil {
		return errors.New("Composer s-a terminat, dar proiectul nu e complet")
	}

	j.step("Creez baza de date")
	d, pass, drop, err := m.newSiteDB(ctx, j.site, j.t.host, "app")
	if err != nil {
		return err
	}
	moved := false
	defer func() {
		if err != nil && !moved {
			err, j.run.DB = drop(err), ""
		}
	}()
	j.run.DB = d.Name
	e := j.newEnv(from)
	e.SetDB(d.Name, d.User, pass, m.dbHost())
	if err := writeEnv(j.site.ID, fm, from+"/.env", e.String()); err != nil {
		return err
	}
	if err := j.makeWriteDirs(ctx, from); err != nil {
		return err
	}

	j.step("Pun fișierele în " + j.t.host)
	if err := j.moveIn(from, pub); err != nil {
		return err
	}
	moved = true
	if err := j.serve(ctx, laravel.PublicDir); err != nil {
		return err
	}
	j.step("Creez tabelele")
	if err := j.sh(ctx, pub, "php artisan package:discover --no-ansi && php artisan migrate --force --no-ansi\n"+artisanLink); err != nil {
		return err
	}
	return j.finish(ctx, pub)
}

// moveIn puts a prepared project in a domain's directory, over the welcome
// page. A failure puts everything back.
func (j *laravelJob) moveIn(from, to string) (err error) {
	smu, _ := sweepLocks.LoadOrStore(j.site.ID, &sync.Mutex{})
	smu.(*sync.Mutex).Lock()
	defer smu.(*sync.Mutex).Unlock()
	if err := j.m.freshHost(j.site, j.fm, j.t.host, to); err != nil { // it took a while
		return err
	}
	ents, err := j.fm.ReadDir(from)
	if err != nil {
		return err
	}
	var done []string
	for _, e := range ents {
		n := e.Name()
		if _, err = os.Lstat(filepath.Join(j.m.OLS.SiteRoot(j.site.Domain), to, n)); err == nil {
			err = fmt.Errorf("%s/%s există deja", to, n)
		} else {
			err = j.fm.Rename(from+"/"+n, to+"/"+n)
		}
		if err != nil {
			for _, n := range done {
				err = errors.Join(err, j.fm.Rename(to+"/"+n, from+"/"+n))
			}
			return fmt.Errorf("mutarea %s: %w", n, err)
		}
		done = append(done, n)
	}
	if err := j.fm.Remove(to + "/index.html"); err != nil {
		log.Printf("%s: %v", j.t.host, err)
	}
	return nil
}

// serve makes a directory of the domain the only one that visitors reach.
func (j *laravelJob) serve(ctx context.Context, webDir string) error {
	j.step("Configurez serverul web")
	if err := j.m.setWebDir(j.site, j.host, webDir); err != nil {
		return err
	}
	j.m.SweepSecretsLogged(j.site.ID)
	if err := j.m.Apply(); err != nil {
		return fmt.Errorf("configurarea OLS: %w", err)
	}
	if !j.t.off {
		t := j.t
		t.pub = path.Join(t.pub, webDir)
		j.m.waitHost(ctx, j.fm, t)
	}
	return nil
}

func (j *laravelJob) finish(ctx context.Context, dir string) error {
	j.m.openPrivate(j.site) // the panel's backups and file manager read these files
	j.m.SweepSecretsLogged(j.site.ID)
	if j.t.off {
		j.warn("%s e oprit: pornește-l ca să verifici paginile", j.t.host)
		return nil
	}
	j.step("Verific site-ul")
	if err := j.m.Restart(ctx, j.site.ID); err != nil { // fresh PHP processes
		j.warn("repornirea site-ului: %v", err)
	}
	j.m.purgeLogged(j.site)
	checked, problem := j.m.checkLaravelPage(ctx, j.site, j.fm, j.t, dir)
	j.run.Checked = checked
	if problem != "" {
		j.warn("%s", problem)
	}
	return nil
}

// checkLaravelPage asks the web server for the home page.
func (m *Manager) checkLaravelPage(ctx context.Context, site *store.Site, fm *files.FM, t wpTarget, dir string) (checked, problem string) {
	last := ""
	for i := range 4 { // the web server reloads in the background
		if i > 0 {
			select {
			case <-ctx.Done():
				return "", last
			case <-time.After(3 * time.Second):
			}
		}
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		resp, _, _, err := m.webGet(rctx, t.url(), http.Header{"Cache-Control": {"no-cache"}})
		cancel()
		switch {
		case err != nil:
			last = err.Error()
		case resp.StatusCode < 400:
			checked = fmt.Sprintf("%s (HTTP %d)", t.url(), resp.StatusCode)
			if l := resp.Header.Get("Location"); l != "" {
				checked = fmt.Sprintf("%s (HTTP %d spre %s)", t.url(), resp.StatusCode, l)
			}
			return checked, ""
		default:
			last = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
	}
	if last == "HTTP 404" || last == "HTTP 401" || last == "HTTP 403" {
		// An API often has no home page.
		return "", "prima pagină răspunde cu " + last + ": e normal doar dacă aplicația nu are o primă pagină"
	}
	m.openPrivate(site) // the log belongs to the site's user
	if e := laravel.LastError(fm, dir); e != "" {
		return "", "prima pagină nu se încarcă (" + last + "). Ultima eroare din storage/logs: " + e
	}
	return "", "prima pagină nu se încarcă (" + last + "): vezi storage/logs și logurile site-ului"
}

// setWebDir changes which part of a domain's directory is served ("" = all of
// it) and what depends on it. The caller applies the configuration.
func (m *Manager) setWebDir(site *store.Site, hostID int64, dir string) error {
	docRoot, old := site.DocRoot(), site.WebDir
	if hostID != 0 {
		_, _, h, err := m.host(site.ID, hostID)
		if err != nil {
			return err
		}
		docRoot, old = h.DocRoot(), h.WebDir
	}
	if dir != "" && !laravel.ValidWebDir(dir) {
		return errors.New("director invalid")
	}
	if err := m.Store.SetWebDir(site.ID, hostID, dir); err != nil {
		return err
	}
	if dir != old && old != "" {
		if err := m.dropLaravelCron(site.ID, path.Join(docRoot, path.Dir(old))); err != nil {
			return err
		}
	}
	if hostID != 0 {
		return nil
	}
	if dir != "" {
		if err := m.Store.SetSiteCMS(site.ID, "laravel", "ok"); err != nil {
			return err
		}
	} else if site.CMS == "laravel" {
		if err := m.Store.SetSiteCMS(site.ID, "", ""); err != nil {
			return err
		}
	}
	site.WebDir = dir
	m.moveKeyFiles(site, path.Join(docRoot, old), path.Join(docRoot, dir))
	return nil
}

// moveKeyFiles takes the search engines' files along to the new root.
func (m *Manager) moveKeyFiles(site *store.Site, from, to string) {
	keys, _ := m.Store.SiteKeys(site.ID)
	if from == to || len(keys) == 0 {
		return
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return
	}
	defer fm.Close()
	for _, k := range keys {
		if k.Kind != "file" {
			continue
		}
		if b, err := fm.ReadText(from + "/" + k.Name); err == nil && b == k.Value {
			if err := fm.WriteText(to+"/"+k.Name, k.Value); err == nil {
				_ = fm.RemoveOne(from + "/" + k.Name)
			}
		}
	}
}

// laravelCron is the command of a project's cron job, relative to the site's
// directory, where cron starts it.
func laravelCron(dir, what string) string {
	if what == "queue" {
		return "cd '" + dir + "' && php artisan queue:work --stop-when-empty --max-time=3000 --tries=3 > /dev/null"
	}
	return "cd '" + dir + "' && php artisan schedule:run > /dev/null"
}

func (m *Manager) dropLaravelCron(siteID int64, dir string) error {
	jobs, err := m.Store.CronJobs(siteID)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if j.Command == laravelCron(dir, "schedule") || j.Command == laravelCron(dir, "queue") {
			if err := m.DeleteCronJob(siteID, j.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// moveLaravelCron follows a project that was moved.
func (m *Manager) moveLaravelCron(siteID int64, from, to string) {
	jobs, _ := m.Store.CronJobs(siteID)
	for _, j := range jobs {
		for _, what := range []string{"schedule", "queue"} {
			if j.Command != laravelCron(from, what) {
				continue
			}
			err := m.DeleteCronJob(siteID, j.ID)
			if err == nil && j.Enabled {
				err = m.AddCronJob(siteID, j.Schedule, laravelCron(to, what))
			}
			if err != nil {
				log.Printf("site %d: cron Laravel: %v", siteID, err)
			}
		}
	}
}

// laravelDir finds the project that a domain serves.
func (m *Manager) laravelDir(siteID int64, host string) (site *store.Site, hostID int64, dir string, err error) {
	site, err = m.Store.Site(siteID)
	if err != nil {
		return nil, 0, "", err
	}
	docRoot, web := site.DocRoot(), site.WebDir
	if host != site.Domain {
		hosts, err := m.Store.SiteHosts(siteID)
		if err != nil {
			return nil, 0, "", err
		}
		i := slices.IndexFunc(hosts, func(h store.SiteHost) bool { return h.Host == host })
		if i < 0 {
			return nil, 0, "", store.ErrNotFound
		}
		hostID, docRoot, web = hosts[i].ID, hosts[i].DocRoot(), hosts[i].WebDir
	}
	if !laravel.ValidWebDir(web) {
		return nil, 0, "", errors.New("proiectul Laravel nu e configurat încă")
	}
	return site, hostID, path.Join(docRoot, path.Dir(web)), nil
}

// SetLaravelCron turns a project's scheduler ("schedule") or queue worker
// ("queue") on or off.
func (m *Manager) SetLaravelCron(siteID int64, host, what string, on bool) error {
	if what != "schedule" && what != "queue" {
		return errors.New("operație necunoscută")
	}
	_, _, dir, err := m.laravelDir(siteID, host)
	if err != nil {
		return err
	}
	jobs, err := m.Store.CronJobs(siteID)
	if err != nil {
		return err
	}
	cmd := laravelCron(dir, what)
	for _, j := range jobs {
		if j.Command == cmd {
			return m.SetCronEnabled(siteID, j.ID, on)
		}
	}
	if !on {
		return nil
	}
	return m.AddCronJob(siteID, "* * * * *", cmd)
}

// LaravelStop serves the domain's whole directory again. The files stay.
func (m *Manager) LaravelStop(siteID int64, host string) error {
	mu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return errors.New("un import, un deploy sau altă operație rulează acum: încearcă după ce se termină")
	}
	defer mu.(*sync.Mutex).Unlock()
	site, hostID, _, err := m.laravelDir(siteID, host)
	if err != nil {
		return err
	}
	if err := m.setWebDir(site, hostID, ""); err != nil {
		return err
	}
	return m.Apply()
}

// setup configures a project that is already in the domain's directory.
func (j *laravelJob) setup(ctx context.Context, o LaravelOpts) (err error) {
	m, fm := j.m, j.fm
	m.openPrivate(j.site)
	dir := path.Join(j.t.pub, o.Sub)
	p := laravel.At(fm, dir)
	if p == nil {
		return fmt.Errorf("nu mai găsesc proiectul Laravel în %s", dir)
	}
	if fi, err := fm.Stat(dir + "/" + laravel.PublicDir + "/index.php"); err != nil || fi.IsDir() {
		return errors.New("proiectul nu are public/index.php: urcă toate fișierele lui")
	}
	if !laravel.AllowsPHP(p.PHP, j.site.PHPVersion) {
		return fmt.Errorf("proiectul cere PHP %s, iar site-ul folosește PHP %s: schimb-o în tab-ul PHP", p.PHP, j.site.PHPVersion)
	}
	if p.Env && !o.NewDB {
		o.Import, j.run.Import = "", ""
	}
	if err := j.dockerData(ctx, dir, o.Import != ""); err != nil {
		return err
	}
	if o.Import != "" {
		if !slices.Contains(laravel.FindSQLite(fm, m.OLS.SiteRoot(j.site.Domain), dir), o.Import) {
			return fmt.Errorf("nu mai găsesc baza SQLite %s", o.Import)
		}
		o.NewDB = true
		p.Exts = append(p.Exts, "pdo_sqlite")
	}
	if o.NewDB || !p.Env {
		p.DB = laravel.DB{Driver: "mysql"} // what the project will use
	}
	if err := j.extensions(p); err != nil {
		return err
	}

	resume := func() {}
	if o.Import != "" {
		resume = j.pause(ctx, dir, p.Vendor)
		defer func() { resume() }()
	}
	j.step("Scriu .env")
	var e *laravel.Env
	old, wrote := "", false
	if p.Env {
		if old, err = fm.ReadText(dir + "/.env"); err != nil {
			return err
		}
		e = laravel.ParseEnv(old)
	} else {
		e = j.newEnv(dir)
		o.NewDB = true
	}
	ready := false
	if o.NewDB {
		d, pass, drop, err2 := m.newSiteDB(ctx, j.site, j.t.host, "app")
		if err2 != nil {
			return err2
		}
		defer func() {
			if err != nil && !ready {
				if wrote { // the data stays where it was, and the project with it
					if old != "" {
						err = errors.Join(err, writeEnv(j.site.ID, fm, dir+"/.env", old))
					} else if rerr := fm.Remove(dir + "/.env"); rerr != nil {
						log.Printf("%s/.env: %v", dir, rerr)
					}
				}
				err, j.run.DB = drop(err), ""
			}
		}()
		j.run.DB = d.Name
		e.SetDB(d.Name, d.User, pass, m.dbHost())
	}
	siteRoot := m.OLS.SiteRoot(j.site.Domain)
	lite := laravel.SQLiteOf(fm, siteRoot, dir, e)
	if lite != nil && lite.Rewrite {
		e.Set("DB_DATABASE", filepath.Join(siteRoot, lite.File))
	}
	if o.Import != "" && !p.Key {
		if k := j.containerKey(o.Import); k != "" {
			e.Set("APP_KEY", k)
		} else {
			j.warn("nu am găsit cheia APP_KEY folosită cu baza %s: am pus una nouă, deci ce a criptat aplicația cu cea veche nu se mai poate citi. Dacă o ai, scrie-o în .env", o.Import)
		}
	}
	if e.Get("APP_KEY") == "" {
		e.Set("APP_KEY", laravel.NewKey())
	}
	if p.Debug {
		e.Set("APP_DEBUG", "false")
		j.warn("APP_DEBUG era pornit și arăta vizitatorilor parolele din .env la orice eroare: l-am oprit")
	}
	if e.Get("APP_URL") == "" || strings.Contains(e.Get("APP_URL"), "localhost") {
		e.Set("APP_URL", j.appURL())
	}
	if e.String() != old {
		if old != "" {
			// Kept where only the site and its owner can read it.
			copy := fmt.Sprintf("%s/env-%s-%s", files.PrivateDir, j.t.host, time.Now().Format("20060102-150405"))
			if err := fm.WriteText(copy, old); err != nil {
				return fmt.Errorf("copia .env: %w", err)
			}
			_ = fm.Chmod(copy, 0o640)
		}
		if err := writeEnv(j.site.ID, fm, dir+"/.env", e.String()); err != nil {
			return fmt.Errorf(".env: %w", err)
		}
		wrote = true
	}
	ready = o.Import == "" // .env names the database now
	if lite != nil && lite.Missing {
		if err := j.newSQLite(ctx, lite.File); err != nil {
			return err
		}
		o.Migrate = true // it is empty
		j.warn("fișierul bazei SQLite lipsea: am creat unul gol, %s. Dacă ai date în cel vechi, urcă-l peste el", lite.File)
	}
	// A cache made on another computer holds its settings and packages.
	if err := j.sh(ctx, dir, "rm -f bootstrap/cache/*.php"); err != nil {
		return err
	}
	if err := j.prepare(ctx, dir, p.Vendor, true); err != nil {
		return err
	}
	if fresh, err := j.checkAppDB(ctx, dir, e, o.NewDB); err != nil {
		return err
	} else if fresh {
		o.Migrate = true
	}
	if o.Import != "" {
		if err := j.importSQLite(ctx, dir, o.Import); err != nil {
			return err
		}
		ready, o.Migrate = true, false
		resume()
	}
	if err := j.serve(ctx, path.Join(o.Sub, laravel.PublicDir)); err != nil {
		return err
	}
	j.step("Pregătesc aplicația")
	if err := j.migrate(ctx, dir, o.Migrate); err != nil {
		return err
	}
	if err := j.sh(ctx, dir, artisanLink); err != nil {
		return err
	}
	// Also with vendor/ in place: it may be of a setup that failed here.
	if err := j.composerScripts(ctx, dir); err != nil {
		j.warn("scripturile Composer ale proiectului au eșuat (%v): repară cauza, apoi apasă „Instalează pachetele”", err)
	}
	if p.NoAssets {
		j.warn("lipsește public/build: rulează „npm run build” pe calculatorul tău și urcă directorul public/build")
	}
	if o.Import != "" {
		j.containerJobs(dir)
	}
	return j.finish(ctx, dir)
}

// migrate runs the migrations, when asked to, and empties the caches. The
// cache often is a table of the database, so optimize:clear comes after them
// and in a script of its own: its error must not hide that of a migration.
func (j *laravelJob) migrate(ctx context.Context, dir string, run bool) error {
	if run {
		if err := j.sh(ctx, dir, "rm -f bootstrap/cache/*.php\nphp artisan migrate --force --no-ansi"); err != nil {
			return err
		}
	}
	return j.sh(ctx, dir, "php artisan optimize:clear --no-ansi || true")
}

// extensions turns on what the project needs.
func (j *laravelJob) extensions(p *laravel.Project) error {
	enable, missing := j.m.laravelExts(j.site, p)
	if len(missing) > 0 {
		return fmt.Errorf("PHP %s nu are extensiile cerute de proiect: %s", j.site.PHPVersion, strings.Join(missing, ", "))
	}
	if len(enable) == 0 {
		return nil
	}
	j.step("Pornesc extensiile PHP " + strings.Join(enable, ", "))
	php, err := j.m.php(j.site.PHPVersion)
	if err != nil {
		return err
	}
	def, _ := j.m.phpDefaults()
	keys := enable
	for k := range php.Enabled(def, phpext.ParseDelta(j.site.PHPExt)) {
		keys = append(keys, k)
	}
	if err := j.m.SetPHPExtensions(j.site.ID, keys, false, false); err != nil {
		return fmt.Errorf("extensiile %s: %w", strings.Join(enable, ", "), err)
	}
	return nil
}

// newSQLite makes an empty database, as the site's user: PHP writes in it and
// next to it.
func (j *laravelJob) newSQLite(ctx context.Context, file string) error {
	return j.sh(ctx, ".", "mkdir -p "+shellQuote(path.Dir(file))+" && touch "+shellQuote(file))
}

// appDBScript prints the database that the application really uses: its
// configuration may not follow .env. Only .env and config/ are loaded, since
// a project's own code may already need the tables.
const appDBScript = `php -r 'require "vendor/autoload.php";
$a = require "bootstrap/app.php";
(new Illuminate\Foundation\Bootstrap\LoadEnvironmentVariables)->bootstrap($a);
(new Illuminate\Foundation\Bootstrap\LoadConfiguration)->bootstrap($a);
$c = $a["config"]; $n = $c["database.default"]; $x = $c["database.connections.".$n] ?? [];
echo "\nhpanel-db:", json_encode(["env" => is_readable($a->environmentFilePath()), "file" => $a->environmentFilePath(),
"name" => (string) $n, "driver" => (string) ($x["driver"] ?? ""), "db" => (string) ($x["database"] ?? ""), "url" => !empty($x["url"])]), "\n";'`

type appDB struct {
	Env                    bool // .env can be read
	File, Name, Driver, DB string
	URL                    bool
}

func (j *laravelJob) appDB(ctx context.Context, dir string) (*appDB, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out := &tailWriter{}
	err := j.m.RunSite(ctx, j.site, "cd '"+dir+"' || exit 1\n"+appDBScript, out)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, out.lastLine())
	}
	_, line, ok := strings.Cut(out.String(), "hpanel-db:")
	line, _, _ = strings.Cut(line, "\n")
	var d appDB
	if !ok || json.Unmarshal([]byte(line), &d) != nil {
		return nil, errors.New("răspuns neașteptat")
	}
	return &d, nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// ownEnv deals with a project that reads its settings from another file than
// .env (Application::loadEnvironmentFrom), which the panel writes. A missing
// one becomes a link to .env; one that exists gets the new database. again:
// something changed.
func (j *laravelJob) ownEnv(ctx context.Context, dir string, d *appDB, e *laravel.Env, newDB bool) (again bool, err error) {
	root := j.m.OLS.SiteRoot(j.site.Domain)
	name, err := filepath.Rel(filepath.Join(root, dir), d.File)
	if err != nil || !filepath.IsLocal(name) || name == ".env" || name == "." {
		return false, nil // the usual one, or not in the project
	}
	file := path.Join(dir, name)
	if _, err := j.fm.Stat(file); errors.Is(err, fs.ErrNotExist) {
		link := strings.Repeat("../", strings.Count(name, "/")) + ".env"
		if err := j.sh(ctx, dir, "mkdir -p "+shellQuote(path.Dir(name))+" && ln -sfn "+shellQuote(link)+" "+shellQuote(name)); err != nil {
			return false, err
		}
		j.warn("proiectul își citește setările din %s, care lipsea: l-am legat de .env", name)
		return true, nil
	}
	if !newDB || !d.Env || d.DB == e.DB().Name {
		return false, nil
	}
	src, err := j.fm.ReadText(file)
	if err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	own := laravel.ParseEnv(src)
	if own.DB() == e.DB() {
		return false, nil // the configuration does not follow it
	}
	copy := fmt.Sprintf("%s/env-%s-%s-%s", files.PrivateDir, j.t.host, path.Base(name), time.Now().Format("20060102-150405"))
	if err := j.fm.WriteText(copy, src); err != nil {
		return false, fmt.Errorf("copia %s: %w", name, err)
	}
	_ = j.fm.Chmod(copy, 0o640)
	for _, k := range []string{"DB_CONNECTION", "DB_HOST", "DB_PORT", "DB_DATABASE", "DB_USERNAME", "DB_PASSWORD", "DB_SOCKET", "DB_URL", "DATABASE_URL"} {
		if e.Has(k) || own.Has(k) {
			own.Set(k, e.Get(k))
		}
	}
	if err := writeEnv(j.site.ID, j.fm, file, own.String()); err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	j.warn("proiectul își citește setările din %s: am scris și acolo baza nouă", name)
	return true, nil
}

// checkAppDB compares the application's database with the one in .env, and
// makes a missing SQLite file, whatever chose it. fresh: it was made now.
func (j *laravelJob) checkAppDB(ctx context.Context, dir string, e *laravel.Env, newDB bool) (fresh bool, err error) {
	want := e.DB()
	d, err := j.appDB(ctx, dir)
	if err == nil {
		again, oerr := j.ownEnv(ctx, dir, d, e, newDB)
		if oerr != nil {
			return false, oerr
		}
		if again {
			d, err = j.appDB(ctx, dir)
		}
	}
	if err != nil {
		// Not a reason to stop: the next commands say what is wrong.
		log.Printf("laravel %s: configurația bazei: %v", j.t.host, err)
		return false, nil
	}
	fmt.Fprintf(j.out, "Aplicația folosește conexiunea %s (%s).\n", d.Name, d.Driver)
	if !d.Env {
		// Shows which directory on the way is closed.
		_ = j.sh(ctx, dir, `id; e=`+shellQuote(d.File)+`; f="$(readlink -m "$e")"; ls -ld "$e" "$f" "$(dirname "$f")" "$HOME/`+files.PrivateDir+`"`)
		return false, fmt.Errorf("aplicația nu poate citi %s, deci nu vede baza de date aleasă: verifică drepturile fișierului", d.File)
	}
	if want.MySQL() && d.Driver != "mysql" && d.Driver != "mariadb" {
		msg := fmt.Sprintf(".env cere MariaDB, dar aplicația folosește conexiunea „%s” (%s): config/database.php sau alt fișier al proiectului nu ține cont de DB_CONNECTION", d.Name, d.Driver)
		if d.Driver == "sqlite" && !filepath.IsAbs(d.DB) {
			return false, errors.New(msg) // SQLite with MariaDB's name as its file
		}
		j.warn("%s", msg)
	}
	if d.Driver != "sqlite" || d.URL || !filepath.IsAbs(d.DB) {
		return false, nil
	}
	rel, err := filepath.Rel(j.m.OLS.SiteRoot(j.site.Domain), d.DB)
	if err != nil || !filepath.IsLocal(rel) {
		return false, nil
	}
	if _, err := j.fm.Stat(rel); !errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	j.warn("fișierul bazei SQLite lipsea: am creat unul gol, %s", rel)
	return true, j.newSQLite(ctx, rel)
}

// composerScripts runs what "composer install --no-scripts" left out.
func (j *laravelJob) composerScripts(ctx context.Context, dir string) error {
	for _, s := range laravel.Scripts(j.fm, dir, "post-autoload-dump", "post-install-cmd") {
		if err := j.composer(ctx, dir, "run-script "+s, ""); err != nil {
			return err
		}
	}
	return nil
}

// prepare completes a project's files: what is always left out of Git and of
// archives, and its packages. later: Composer's scripts wait for the
// migrations (composerScripts), because they start the application, and many
// read their tables as soon as they start.
func (j *laravelJob) prepare(ctx context.Context, dir string, vendor, later bool) error {
	if err := j.makeWriteDirs(ctx, dir); err != nil {
		return err
	}
	if err := j.htaccess(dir); err != nil {
		return err
	}
	if vendor {
		return nil
	}
	j.step("Instalez pachetele (composer install)")
	if later {
		return j.composer(ctx, dir, composerInstall+" --no-scripts", preferDist)
	}
	return j.composer(ctx, dir, composerInstall, preferDist)
}

func (j *laravelJob) action(ctx context.Context, dir string, o LaravelOp) error {
	if laravel.At(j.fm, dir) == nil {
		return fmt.Errorf("nu mai găsesc proiectul Laravel în %s", dir)
	}
	j.step(o.Name)
	if o.Key == "composer" {
		if err := j.composer(ctx, dir, composerInstall, preferDist); err != nil {
			return err
		}
	} else if err := j.sh(ctx, dir, o.script); err != nil {
		return err
	}
	j.m.openPrivate(j.site)
	if o.Key == "composer" || o.Key == "optimize" || o.Key == "clear" {
		if !j.t.off { // PHP keeps the old code in memory
			if err := j.m.Restart(ctx, j.site.ID); err != nil {
				j.warn("repornirea site-ului: %v", err)
			}
		}
	}
	j.m.purgeLogged(j.site)
	return nil
}

// LaravelGitMigrate reports whether a Git deploy runs the migrations.
func (m *Manager) LaravelGitMigrate(siteID int64) bool {
	return m.Store.Setting(laravelGitKey(siteID)) != "off"
}

func (m *Manager) SetLaravelGitMigrate(siteID int64, on bool) error {
	v := ""
	if !on {
		v = "off"
	}
	return m.Store.SetSetting(laravelGitKey(siteID), v)
}

// laravelTarget is the domain whose Laravel project is exactly the directory
// a Git deploy writes in, or nil. web is what it serves: public/, or "" for a
// project that was not configured.
func (m *Manager) laravelTarget(site *store.Site, target, web string) *laravelJob {
	if m.LaravelOff(site) != "" {
		return nil
	}
	j := &laravelJob{m: m, site: site, out: &tailWriter{}}
	host := ""
	if site.WebDir == web && site.DocRoot() == target {
		host = site.Domain
	}
	hosts, _ := m.Store.SiteHosts(site.ID)
	for _, h := range hosts {
		if h.WebDir == web && h.DocRoot() == target {
			host, j.host = h.Host, h.ID
		}
	}
	if host == "" {
		return nil
	}
	t, err := m.wpTarget(site, host, false)
	if err != nil {
		return nil
	}
	j.t = t
	return j
}

// laravelGitKeep is what a deploy leaves in place in a Laravel project: what
// is never in its repository.
var laravelGitKeep = []string{".env", "storage", "vendor"}

// keepSQLite moves the project's SQLite database from the target of a deploy
// into the new files, which replace its directory. back returns it if they
// did not take their place.
func (j *laravelJob) keepSQLite(fm *files.FM, target, stage string) (back func(), err error) {
	back = func() {}
	src, _ := fm.ReadText(target + "/.env") // without one, the project's own choice
	lite := laravel.SQLiteOf(fm, j.m.OLS.SiteRoot(j.site.Domain), target, laravel.ParseEnv(src))
	if lite == nil || lite.Missing {
		return back, nil
	}
	rel, ok := strings.CutPrefix(lite.File, target+"/")
	if top, _, _ := strings.Cut(rel, "/"); !ok || slices.Contains(laravelGitKeep, top) {
		return back, nil
	}
	var moved []string
	back = func() {
		for _, r := range moved {
			if _, err := fm.Stat(target + "/" + r); !errors.Is(err, fs.ErrNotExist) {
				continue
			}
			err := fm.Mkdir(path.Dir(target + "/" + r))
			if err == nil {
				err = fm.Rename(stage+"/"+r, target+"/"+r)
			}
			if err != nil {
				log.Printf("%s: %s: %v", j.site.Domain, r, err)
			}
		}
	}
	if err := fm.Mkdir(path.Dir(stage + "/" + rel)); err != nil {
		return back, err
	}
	for _, x := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := fm.Stat(target + "/" + rel + x); err != nil {
			continue
		}
		if _, err := fm.Stat(stage + "/" + rel + x); err == nil { // the repository's copy
			if err := fm.Remove(stage + "/" + rel + x); err != nil {
				return back, err
			}
		}
		if err := fm.Rename(target+"/"+rel+x, stage+"/"+rel+x); err != nil {
			return back, err
		}
		moved = append(moved, rel+x)
	}
	return back, nil
}

// unpacked gives a project that is not configured the packages its files came
// without: otherwise it shows only an error.
func (j *laravelJob) unpacked(ctx context.Context, fm *files.FM) error {
	j.fm = fm
	defer j.clean()
	j.m.openPrivate(j.site)
	if err := j.prepare(ctx, j.t.pub, false, true); err != nil {
		return err
	}
	if err := j.composerScripts(ctx, j.t.pub); err != nil { // they may need the database
		log.Printf("git %s: %v", j.t.host, err)
	}
	j.m.openPrivate(j.site)
	return nil
}

// deployed finishes a Git deploy of a Laravel project.
func (j *laravelJob) deployed(ctx context.Context, fm *files.FM) error {
	dir := j.t.pub
	if laravel.At(fm, dir) == nil {
		return fmt.Errorf("în %s nu mai e un proiect Laravel, dar e servit doar directorul public/: schimbă din pagina Laravel", dir)
	}
	j.fm = fm
	defer j.clean()
	j.m.openPrivate(j.site)
	if err := j.prepare(ctx, dir, false, true); err != nil {
		return err
	}
	if src, err := fm.ReadText(dir + "/.env"); err == nil { // the deploy removed what setup added
		if _, err := j.checkAppDB(ctx, dir, laravel.ParseEnv(src), false); err != nil {
			return err
		}
	}
	if err := j.migrate(ctx, dir, j.m.LaravelGitMigrate(j.site.ID)); err != nil {
		return err
	}
	if err := j.sh(ctx, dir, artisanLink+"php artisan queue:restart --no-ansi || true"); err != nil {
		return err
	}
	if err := j.composerScripts(ctx, dir); err != nil {
		return err
	}
	j.m.openPrivate(j.site)
	return nil
}

// pickLaravel chooses the project the dump belongs to.
func pickLaravel(found []*laravel.Project, dumpDB string) (*laravel.Project, error) {
	if len(found) == 1 {
		return found[0], nil
	}
	var match []*laravel.Project
	for _, p := range found {
		if dumpDB != "" && p.DB.Name == dumpDB {
			match = append(match, p)
		}
	}
	if len(match) == 1 {
		return match[0], nil
	}
	return nil, fmt.Errorf("arhiva are %d proiecte Laravel și nu e clar căruia îi aparține baza de date %q", len(found), dumpDB)
}

// importLaravel is importWordPress for an archive with a Laravel project,
// already unpacked in stage/new.
func (m *Manager) importLaravel(ctx context.Context, site *store.Site, t wpTarget, w *WPImport, fm *files.FM, stage string, found []*laravel.Project) (err error) {
	w.App = "Laravel"
	if off := m.LaravelOff(site); off != "" {
		return errors.New(off)
	}
	dumpDB, err := dumpDatabase(fm, w.Dump)
	if err != nil {
		return err
	}
	p, err := pickLaravel(found, dumpDB)
	if err != nil {
		return err
	}
	w.Source = strings.TrimPrefix(strings.TrimPrefix(p.Dir, stage+"/new"), "/")
	switch {
	case !p.Env:
		return errors.New("proiectul Laravel din arhivă nu are fișierul .env, fără care datele criptate nu se mai pot citi")
	case p.DB.Driver != "" && !p.DB.MySQL():
		return fmt.Errorf("proiectul folosește o bază %s: importul automat merge doar cu MySQL sau MariaDB", p.DB.Driver)
	case dumpDB != "" && p.DB.Name != "" && dumpDB != p.DB.Name:
		return fmt.Errorf("fișierul SQL e al bazei %s, dar proiectul din arhivă folosește baza %s: nu sunt perechea corectă", dumpDB, p.DB.Name)
	case !laravel.AllowsPHP(p.PHP, site.PHPVersion):
		return fmt.Errorf("proiectul cere PHP %s, iar site-ul folosește PHP %s: schimb-o în tab-ul PHP", p.PHP, site.PHPVersion)
	}
	if n := len(found) - 1; n > 0 {
		w.Warnings = append(w.Warnings, fmt.Sprintf("arhiva mai conține %d proiecte Laravel, care nu au fost importate", n))
	}
	j := &laravelJob{m: m, site: site, t: t, fm: fm, out: &tailWriter{}}
	defer j.clean()
	if err := j.extensions(p); err != nil {
		return err
	}

	m.wpStep(site.ID, w, "Creez baza de date")
	d, pass, drop, err := m.newSiteDB(ctx, site, t.host, "app")
	if err != nil {
		return err
	}
	w.DB = d.Name
	swapped := false
	defer func() {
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
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()").Scan(&w.Tables); err != nil {
		return err
	}

	m.wpStep(site.ID, w, "Scriu .env")
	src, err := fm.ReadText(p.Dir + "/.env")
	if err != nil {
		return err
	}
	if old := oldRoot(w.Source); old != "" {
		src = strings.ReplaceAll(src, old, filepath.Join(m.OLS.SiteRoot(site.Domain), t.pub))
	}
	e := laravel.ParseEnv(src)
	e.SetDB(d.Name, d.User, pass, m.dbHost())
	if u, err := url.Parse(e.Get("APP_URL")); err == nil && u.Hostname() != "" && u.Hostname() != "localhost" {
		w.OldHost = strings.TrimPrefix(u.Hostname(), "www.")
	}
	e.Set("APP_URL", j.appURL())
	if w.OldHost != "" && w.OldHost != t.host {
		for _, k := range []string{"ASSET_URL", "SESSION_DOMAIN", "SANCTUM_STATEFUL_DOMAINS"} {
			if v := e.Get(k); strings.Contains(v, w.OldHost) {
				e.Set(k, strings.ReplaceAll(v, w.OldHost, t.host))
			}
		}
		w.Warnings = append(w.Warnings, "adresa nouă e scrisă în .env; dacă aplicația a salvat adresa "+w.OldHost+" și în baza de date, acolo a rămas neschimbată")
	}
	if keys := e.DropRemoteServices(); len(keys) > 0 {
		x := "Redis/Memcached al serverului vechi nu e aici: am schimbat " + strings.Join(keys, ", ") + " în .env ca să folosească fișiere"
		if slices.Contains(keys, "QUEUE_CONNECTION") {
			x += ", iar coada rulează direct, fără worker"
		}
		w.Warnings = append(w.Warnings, x)
	}
	if e.Get("APP_KEY") == "" {
		e.Set("APP_KEY", laravel.NewKey())
	}
	if p.Debug {
		e.Set("APP_DEBUG", "false")
		w.Warnings = append(w.Warnings, "APP_DEBUG era pornit și arăta vizitatorilor parolele din .env la orice eroare: l-am oprit")
	}
	if err := writeEnv(site.ID, fm, p.Dir+"/.env", e.String()); err != nil {
		return err
	}
	if back, err := fm.ReadText(p.Dir + "/.env"); err != nil {
		return err
	} else if err := m.laravelDB(ctx, laravel.ParseEnv(back).DB()); err != nil {
		return fmt.Errorf("conexiunea cu datele din .env nu merge: %w", err)
	}
	// What Laravel cached holds the old server's paths and passwords.
	for _, c := range []string{"bootstrap/cache", "storage/framework/views"} {
		ents, _ := fm.ReadDir(p.Dir + "/" + c)
		for _, x := range ents {
			if strings.HasSuffix(x.Name(), ".php") {
				if err := fm.RemoveOne(p.Dir + "/" + c + "/" + x.Name()); err != nil {
					return err
				}
			}
		}
	}
	if w.Files, err = openModes(filepath.Join(m.OLS.SiteRoot(site.Domain), p.Dir)); err != nil {
		return err
	}
	if err := fm.Chmod(p.Dir+"/.env", 0o640); err != nil {
		return err
	}
	if !p.Vendor {
		m.wpStep(site.ID, w, "Instalez pachetele (composer install)")
	}
	if err := j.prepare(ctx, p.Dir, p.Vendor, true); err != nil {
		return err
	}
	if _, err := j.checkAppDB(ctx, p.Dir, e, true); err != nil {
		return err
	}
	if !p.Vendor {
		if err := j.composerScripts(ctx, p.Dir); err != nil {
			return err
		}
	}
	m.openPrivate(site) // Composer's files belong to the site's user

	if t.add {
		if err := m.addImportHost(ctx, site, &t, fm, w); err != nil {
			return err
		}
		hosts, err := m.Store.SiteHosts(site.ID)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			if h.Host == t.host {
				j.host = h.ID
			}
		}
	} else if t.host != site.Domain {
		hosts, err := m.Store.SiteHosts(site.ID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(hosts, func(h store.SiteHost) bool { return h.Host == t.host })
		if i < 0 {
			return store.ErrNotFound
		}
		j.host = hosts[i].ID
	}
	j.t = t

	m.wpStep(site.ID, w, "Salvez fișierele vechi și pun site-ul nou")
	if err := m.swapSite(site, t, fm, p.Dir, stage+"/old", w); err != nil {
		if t.add {
			err = fmt.Errorf("%w (subdomeniul %s a fost creat și a rămas)", err, t.host)
		}
		return err
	}
	swapped = true
	w.Config = t.pub + "/.env"
	if err := j.serve(ctx, laravel.PublicDir); err != nil {
		return err
	}
	if m.MalwareOn() {
		if err := m.MalwareScan(site.ID, true); err != nil {
			log.Printf("%s: scanare după import: %v", site.Domain, err)
		}
	}
	if err := j.sh(ctx, t.pub, "php artisan package:discover --no-ansi || exit 1\n"+artisanLink); err != nil {
		w.Warnings = append(w.Warnings, "php artisan: "+err.Error())
	}
	m.openPrivate(site)
	if p.NoAssets {
		w.Warnings = append(w.Warnings, "lipsește public/build: rulează „npm run build” pe calculatorul tău și urcă directorul public/build")
	}
	w.Warnings = append(w.Warnings, "dacă aplicația are sarcini programate sau o coadă, pornește-le din pagina Laravel a site-ului")
	if t.off {
		w.Warnings = append(w.Warnings, t.host+" e oprit: pornește-l ca să verifici paginile")
		return nil
	}
	m.wpStep(site.ID, w, "Verific site-ul")
	if err := m.Restart(ctx, site.ID); err != nil {
		w.Warnings = append(w.Warnings, "repornirea site-ului: "+err.Error())
	}
	m.purgeLogged(site)
	checked, problem := m.checkLaravelPage(ctx, site, fm, t, t.pub)
	w.Checked = checked
	if problem != "" {
		w.Warnings = append(w.Warnings, problem)
	}
	return nil
}
