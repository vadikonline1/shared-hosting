package sites

import (
	"archive/zip"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/cms"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/wpimport"
)

// The WordPress page: plugins, themes, users, settings and upkeep of the
// WordPress in any of a site's domains. What loads WordPress runs through
// WP-CLI as the site's Linux user, like the Laravel commands; the panel only
// edits files and reads the list that the site wrote.

// WPPlugin is a plugin or a theme.
type WPPlugin struct {
	Slug    string `json:"slug"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Author  string `json:"author"`
	About   string `json:"about"`
	Active  bool   `json:"active"`
	Auto    bool   `json:"auto"`
	New     string `json:"new"`    // the version to update to
	Locked  bool   `json:"locked"` // the update needs a licence
	Known   bool   `json:"known"`  // someone offers updates for it
	// Themes only.
	Parent string `json:"parent"`
	Used   bool   `json:"used"` // the parent of the active one
	Error  string `json:"error"`
}

// Updatable reports whether the panel can bring the new version.
func (p WPPlugin) Updatable() bool { return p.New != "" && !p.Locked }

// WPUser is an account in WordPress.
type WPUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	Posts int    `json:"posts"`
}

// WPRole is one of WordPress's roles.
type WPRole struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// WPPage can be the home page.
type WPPage struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
}

// WPInfo is what a WordPress has, as it said itself at At.
type WPInfo struct {
	Version     string            `json:"version"`
	Update      string            `json:"update"`
	Locale      string            `json:"locale"`
	Package     string            `json:"package"`
	PHP         string            `json:"php"`
	DB          string            `json:"db"`
	URL         string            `json:"url"`
	Multisite   bool              `json:"multisite"`
	Plugins     []WPPlugin        `json:"plugins"`
	MU          []string          `json:"mu"`
	Dropins     []string          `json:"dropins"`
	Themes      []WPPlugin        `json:"themes"`
	Users       []WPUser          `json:"users"`
	UserCount   int               `json:"user_count"`
	Roles       []WPRole          `json:"roles"`
	Options     map[string]string `json:"options"`
	Pages       []WPPage          `json:"pages"`
	Zones       []string          `json:"zones"`
	Langs       []string          `json:"langs"`
	LangUpdates int               `json:"lang_updates"`
	Counts      map[string]int    `json:"counts"`
	Const       map[string]bool   `json:"const"`
	CoreAuto    string            `json:"core_auto"`
	Tables      int               `json:"tables"`
	Size        int64             `json:"size"`
	Free        int64             `json:"free"`

	Domain string    `json:"domain"`
	At     time.Time `json:"at"`
	// Broken: a plugin or the theme stops WordPress; the list was made
	// without loading them. Err: no list could be made.
	Broken string `json:"broken,omitempty"`
	Down   bool   `json:"down,omitempty"` // visitors get an error too
	// NoCLI: why WP-CLI can't load the site, which works by itself. Skip is
	// what WP-CLI leaves out then, also for Broken.
	NoCLI string `json:"nocli,omitempty"`
	Skip  string `json:"skip,omitempty"`
	Err   string `json:"err,omitempty"`
}

var wpCulpritRe = regexp.MustCompile(`/wp-content/(plugin|theme)s/([^/\s:]+)`)

// Culprit names what an error comes from, for people ("" = not known).
func (i *WPInfo) Culprit() string {
	m := wpCulpritRe.FindStringSubmatch(i.Broken + i.NoCLI)
	if m == nil {
		return ""
	}
	l, what := i.Plugins, "pluginul "
	if m[1] == "theme" {
		l, what = i.Themes, "tema "
	}
	for _, p := range l {
		if p.Slug == m[2] {
			return what + p.Name
		}
	}
	return what + m[2]
}

// Updates counts what can be updated.
func (i *WPInfo) Updates() (n int) {
	if i.Update != "" {
		n++
	}
	return n + i.PluginUpdates() + i.ThemeUpdates()
}

func countUpdates(l []WPPlugin) (n int) {
	for _, p := range l {
		if p.Updatable() {
			n++
		}
	}
	return n
}

// PluginUpdates and ThemeUpdates count the new versions.
func (i *WPInfo) PluginUpdates() int { return countUpdates(i.Plugins) }
func (i *WPInfo) ThemeUpdates() int  { return countUpdates(i.Themes) }

// ActivePlugins counts the plugins that are on.
func (i *WPInfo) ActivePlugins() (n int) {
	for _, p := range i.Plugins {
		if p.Active {
			n++
		}
	}
	return n
}

// Theme is the active theme.
func (i *WPInfo) Theme() WPPlugin {
	for _, t := range i.Themes {
		if t.Active {
			return t
		}
	}
	return WPPlugin{}
}

// RoleName is a role's name for people.
func (i *WPInfo) RoleName(key string) string {
	for _, r := range i.Roles {
		if r.Key == key {
			return r.Name
		}
	}
	if key == "" {
		return "fără rol"
	}
	return key
}

// Cleanable counts what the clean-up would delete.
func (i *WPInfo) Cleanable() int {
	return i.Counts["revisions"] + i.Counts["trash"] + i.Counts["spam"] + i.Counts["transients"]
}

// WPRun is the last operation on a site's WordPress, kept as a setting.
type WPRun struct {
	Domain  string    `json:"domain"`
	Host    string    `json:"host"`
	Op      string    `json:"op"`
	Title   string    `json:"title"`
	Running bool      `json:"running"`
	Step    string    `json:"step"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended"`
	Error   string    `json:"error,omitempty"`

	Output   string   `json:"output,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// WPOpts is what the forms choose.
type WPOpts struct {
	Items    []string // slugs of plugins or themes
	Zip      string   // a staged upload
	Activate bool
	On       bool
	Args     map[string]any // for the helper; may hold a password
	Old, New string         // search and replace
	Lang     string
	Admin    cms.Admin // a new WordPress
}

var (
	wpRuns    sync.Map                                          // site id -> true while an operation runs
	wpLive    sync.Map                                          // site id -> its *tailWriter
	wpFresh   sync.Map                                          // info key -> true while the list is made
	wpSlugRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`) // on wordpress.org
	wpLangRe  = regexp.MustCompile(`^[a-z]{2,3}(_[A-Z]{2})?(_[a-z0-9]{2,12})?$`)
	wpVerRe   = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)
	wpTextRe  = regexp.MustCompile(`^[A-Za-z0-9/][A-Za-z0-9._~:/?#@%&=+,-]{2,199}$`)
	wpOnDisk  = regexp.MustCompile(`^[^./\\'"\x00-\x1f` + "`" + `$!*?\[\]{}|<>;&()-][^/\\'"\x00-\x1f` + "`" + `$!*?\[\]{}|<>;&()]{0,199}$`)
	wpKeepFor = 30 * time.Minute
)

func wpRunKey(id int64) string               { return fmt.Sprintf("wprun:%d", id) }
func wpInfoKey(id int64, host string) string { return fmt.Sprintf("wpinfo:%d:%s", id, host) }

// forgetWP deletes what the panel kept about a deleted site's WordPress.
func (m *Manager) forgetWP(id int64) {
	for _, p := range []string{"wprun", "wpinfo", "wpaccess"} {
		if err := m.Store.DropSettings(fmt.Sprintf("%s:%d", p, id)); err != nil {
			log.Printf("site %d: %v", id, err)
		}
	}
}

// WPOff says why the panel can't manage WordPress on this site ("" = it can).
func (m *Manager) WPOff(site *store.Site) string {
	switch {
	case site.Kind != "php":
		return "WordPress merge doar în site-uri PHP."
	case m.RunSite == nil || m.WPCLI == nil:
		return "Comenzile WordPress cer câte un utilizator Linux pe site (instalare fără --shared-sites-user)."
	}
	if m.RunSiteOff != nil {
		return m.RunSiteOff()
	}
	return ""
}

// WPCanInstall reports whether a domain has room for a new WordPress.
func (m *Manager) WPCanInstall(site *store.Site, h HostInfo) bool {
	if m.WordPress == nil || m.DB == nil || h.WordPress || h.WebDir != "" || h.Stopped || site.CMSStatus == "installing" {
		return false
	}
	return m.wpFree(site, h.Host) == nil
}

// wpFree refuses a domain that has something on it, like the install page.
func (m *Manager) wpFree(site *store.Site, host string) error {
	for _, t := range m.InstallTargets(site) {
		if t.Host == host {
			if t.Busy != "" {
				return errors.New(t.Busy)
			}
			return nil
		}
	}
	return errors.New(host + " nu mai e în site")
}

// WPRun returns the last operation on a site, or nil.
func (m *Manager) WPRun(site *store.Site) *WPRun {
	var r WPRun
	if json.Unmarshal([]byte(m.Store.Setting(wpRunKey(site.ID))), &r) != nil || r.Domain != site.Domain {
		return nil
	}
	if _, on := wpRuns.Load(site.ID); r.Running && !on {
		r.Running = false
		r.Error = "operația a fost întreruptă de repornirea panoului (pasul: " + r.Step + "). Pornește-o din nou."
	}
	return &r
}

// WPOutput is what the running operation printed until now.
func (m *Manager) WPOutput(siteID int64) string {
	if v, ok := wpLive.Load(siteID); ok {
		return v.(*tailWriter).String()
	}
	return ""
}

// WPInfo returns the last list of a domain's WordPress, or nil.
func (m *Manager) WPInfo(site *store.Site, host string) *WPInfo {
	var i WPInfo
	if json.Unmarshal([]byte(m.Store.Setting(wpInfoKey(site.ID, host))), &i) != nil || i.Domain != site.Domain {
		return nil
	}
	if i.Broken != "" && i.Skip == "" { // made by an older version: read it again
		i.Skip, i.At = safeMode, time.Time{}
	}
	return &i
}

// WPRefreshing reports whether the list is being made now.
func (m *Manager) WPRefreshing(siteID int64, host string) bool {
	_, on := wpFresh.Load(wpInfoKey(siteID, host))
	return on
}

// WPMaintenance reports whether visitors see WordPress's maintenance page.
func (m *Manager) WPMaintenance(site *store.Site, h HostInfo) bool {
	_, err := os.Stat(path.Join(m.OLS.SiteRoot(site.Domain), h.Dir, ".maintenance"))
	return err == nil
}

// RefreshWP makes the list again in the background, unless the last one is
// recent (force = always). It needs no lock: it changes nothing.
func (m *Manager) RefreshWP(site *store.Site, host string, force bool) {
	if i := m.WPInfo(site, host); !force && i != nil && time.Since(i.At) < wpKeepFor {
		return
	}
	if _, on := wpRuns.Load(site.ID); on || m.WPOff(site) != "" {
		return // the operation ends with a new list
	}
	j, err := m.newWPJob(site, host)
	if err != nil {
		return
	}
	key := wpInfoKey(site.ID, host)
	if _, on := wpFresh.LoadOrStore(key, true); on {
		j.fm.Close()
		return
	}
	go func() {
		defer wpFresh.Delete(key)
		defer j.fm.Close()
		defer j.clean()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := j.list(ctx, false); err != nil {
			log.Printf("wordpress %s: %v", host, err)
		}
	}()
}

type wpJob struct {
	laravelJob // its files, output and commands; its own run stays nil
	run        *WPRun
	info       *WPInfo
	ready      bool // WP-CLI is in place
}

func (m *Manager) newWPJob(site *store.Site, host string) (*wpJob, error) {
	t, err := m.wpTarget(site, host, false)
	if err != nil {
		return nil, err
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil, err
	}
	return &wpJob{laravelJob: laravelJob{m: m, site: site, t: t, fm: fm, out: &tailWriter{}}, info: m.WPInfo(site, host)}, nil
}

func (j *wpJob) save() {
	b, _ := json.Marshal(j.run)
	if err := j.m.Store.SetSetting(wpRunKey(j.site.ID), string(b)); err != nil {
		log.Printf("wordpress %s: %v", j.t.host, err)
	}
}

func (j *wpJob) step(format string, a ...any) {
	if j.run != nil {
		j.run.Step, j.run.Output = fmt.Sprintf(format, a...), j.out.String()
		j.save()
	}
}

func (j *wpJob) warn(format string, a ...any) {
	j.run.Warnings = append(j.run.Warnings, fmt.Sprintf(format, a...))
}

// prepare puts WP-CLI and the helper in the site's tmp/.
func (j *wpJob) prepare(ctx context.Context) error {
	if j.ready {
		return nil
	}
	phar, err := j.m.WPCLI.Fetch(ctx)
	if err != nil {
		return err
	}
	j.tmp = fmt.Sprintf("tmp/wp-cli-%d", time.Now().UnixNano())
	if err := j.fm.Mkdir(j.tmp); err != nil {
		return err
	}
	f, err := os.Open(phar)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := j.fm.Upload(j.tmp, "wp-cli.phar", f); err != nil {
		return err
	}
	for n, src := range map[string]string{"helper.php": cms.Helper, "direct.php": cms.Direct} {
		if err := j.fm.WriteText(j.tmp+"/"+n, src); err != nil {
			return err
		}
	}
	j.ready = true
	return nil
}

// safeMode loads WordPress without its plugins and themes.
const safeMode = " --skip-plugins --skip-themes"

// wp runs WP-CLI commands, one on each line, in the domain's directory until
// one fails. Their words were checked: they hold no quotes.
func (j *wpJob) wp(ctx context.Context, cmds ...string) error {
	if err := j.prepare(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	var s strings.Builder
	fmt.Fprintf(&s, "umask 002\nexport NO_COLOR=1 TERM=dumb COLUMNS=400 WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1 WP_CLI_CACHE_DIR=\"$HOME/%s/cache\"\n", j.tmp)
	fmt.Fprintf(&s, "wp() { php -d memory_limit=512M \"$HOME/%s/wp-cli.phar\" --url='%s' --no-color \"$@\"; }\ncd '%s' || exit 1\n", j.tmp, strings.TrimSuffix(j.t.url(), "/"), j.t.pub)
	for _, c := range cmds {
		if j.info != nil && j.info.Skip != "" && strings.HasPrefix(c, "wp ") && !strings.Contains(c, safeMode) {
			c += j.info.Skip
		}
		if strings.HasPrefix(c, "wp ") && !strings.Contains(c, "helper.php") {
			fmt.Fprintf(j.out, "$ %s\n", c)
		}
		s.WriteString(c + " || exit 1\n")
	}
	if err := j.m.RunSite(ctx, j.site, s.String(), j.out); err != nil {
		if why := wpReason(j.out.String()); why != "" {
			return errors.New(why)
		}
		return err
	}
	return nil
}

// wpReason finds in what the last command printed why it failed.
func wpReason(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	warning, last := "", ""
	for _, l := range slices.Backward(lines) {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "$ ") {
			break
		}
		for _, k := range []string{"Uncaught ", "Fatal error: ", "Parse error: "} {
			if _, why, ok := strings.Cut(l, k); ok {
				return strings.TrimSpace(why)
			}
		}
		if w, ok := strings.CutPrefix(l, "Warning: "); ok && warning == "" {
			warning = w // it says more than the error after it
		}
		if last == "" {
			last = strings.TrimPrefix(l, "Error: ")
		}
	}
	if warning != "" {
		return warning
	}
	return last
}

// helper runs one action of cms.Helper.
func (j *wpJob) helper(ctx context.Context, action, flags string, in map[string]any) error {
	c := `wp eval-file "$HOME/%s/helper.php" ` + action + flags
	if j.info != nil && j.info.NoCLI != "" {
		c = "php -d memory_limit=512M \"$HOME/%s/direct.php\" '" + j.t.url() + "' \"$PWD\" " + action
	}
	if err := j.prepare(ctx); err != nil {
		return err
	}
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	p := j.tmp + "/in.json"
	if err := j.fm.WriteText(p, string(b)); err != nil {
		return err
	}
	defer j.fm.Remove(p) // it may hold a password
	return j.wp(ctx, fmt.Sprintf(c, j.tmp))
}

// list asks WordPress what it has and keeps the answer. quick does not look
// for new versions again.
func (j *wpJob) list(ctx context.Context, quick bool) error {
	in := map[string]any{"quick": quick}
	j.info = nil // plugins are tried again each time
	broken, noCLI, skip := "", "", ""
	out, show := j.out, &tailWriter{}
	j.out = show // the list is not one of the user's commands
	defer func() { j.out = out }()
	err := j.helper(ctx, "info", "", in)
	if err != nil && ctx.Err() == nil && j.ready {
		why := err.Error()
		skip = safeMode
		if strings.Contains(why, "/wp-content/themes/") {
			skip = " --skip-themes" // the plugins stay: the paid ones bring their own updates
		}
		// Like a visit, outside WP-CLI.
		j.info = &WPInfo{NoCLI: why}
		if err = j.helper(ctx, "info", "", in); err == nil {
			noCLI = why
		} else {
			j.info, broken = nil, why
			if err = j.helper(ctx, "info", skip, in); err != nil && skip != safeMode {
				skip = safeMode
				err = j.helper(ctx, "info", skip, in)
			}
		}
	}
	i := &WPInfo{}
	if err == nil {
		p := j.tmp + "/out.json"
		if _, serr := j.fm.ReadText(p); serr != nil {
			j.m.openPrivate(j.site)
		}
		var src string
		if src, err = j.fm.ReadText(p); err == nil {
			err = json.Unmarshal([]byte(src), i)
		}
	}
	if err != nil {
		// The old list stays, with the reason it is old.
		if old := j.m.WPInfo(j.site, j.t.host); old != nil {
			i = old
		}
		i.Err, broken, noCLI, skip = err.Error(), i.Broken, i.NoCLI, i.Skip
	}
	i.Domain, i.At, i.Broken, i.NoCLI, i.Skip = j.site.Domain, time.Now(), broken, noCLI, skip
	i.Down = broken != "" && !j.t.off && j.loads(ctx) != nil
	j.info = i
	b, _ := json.Marshal(i)
	return errors.Join(err, j.m.Store.SetSetting(wpInfoKey(j.site.ID, j.t.host), string(b)))
}

// loads asks the web server for the home page and the login. Only an error of
// the server counts: pages that moved or are private are the site's choice.
func (j *wpJob) loads(ctx context.Context) error {
	for _, p := range []string{"", "wp-login.php"} {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		resp, body, _, err := j.m.webGet(rctx, j.t.url()+p, http.Header{"Cache-Control": {"no-cache"}})
		cancel()
		switch {
		case err != nil:
			return err
		case resp.StatusCode >= 500:
			return fmt.Errorf("/%s răspunde cu HTTP %d", p, resp.StatusCode)
		case strings.Contains(string(body), "Error establishing a database connection"):
			return errors.New("WordPress nu se conectează la baza de date")
		}
	}
	return nil
}

// try makes a change and takes it back if the site stops working. A site that
// did not work before is not judged.
func (j *wpJob) try(ctx context.Context, change, undo func() error) error {
	watch := !j.t.off && j.loads(ctx) == nil
	if err := change(); err != nil {
		// It may have stopped in the middle.
		if watch && undo != nil && j.loads(ctx) != nil {
			if uerr := undo(); uerr != nil {
				return fmt.Errorf("%w; site-ul nu mai merge și schimbarea nu a putut fi anulată: %v", err, uerr)
			}
		}
		return err
	}
	if !watch {
		return nil
	}
	var err error
	for range 2 {
		select { // OPcache looks at the files again after two seconds
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wpSettle):
		}
		if err = j.loads(ctx); err == nil {
			return nil
		}
	}
	if undo == nil {
		return fmt.Errorf("site-ul nu mai merge după schimbare (%w)", err)
	}
	if uerr := undo(); uerr != nil {
		return fmt.Errorf("site-ul nu mai merge după schimbare (%w) și schimbarea nu a putut fi anulată: %v", err, uerr)
	}
	return fmt.Errorf("site-ul nu mai mergea (%w), așa că schimbarea a fost anulată", err)
}

// wpSettle is shorter in tests.
var wpSettle = 2500 * time.Millisecond

// wpOp is an operation on a WordPress that exists.
type wpOp struct {
	title string
	quick bool // no new versions to look for afterwards
	do    func(j *wpJob, ctx context.Context, o WPOpts) error
}

var wpOps map[string]wpOp

func init() {
	wpOps = map[string]wpOp{
		"refresh":     {"Reîmprospătarea listei", false, func(*wpJob, context.Context, WPOpts) error { return nil }},
		"update-all":  {"Actualizarea completă", false, (*wpJob).updateAll},
		"core-update": {"Actualizarea WordPress", false, func(j *wpJob, ctx context.Context, _ WPOpts) error { return j.updateCore(ctx) }},
		"core-repair": {"Reinstalarea fișierelor WordPress", false, (*wpJob).repairCore},
		"check":       {"Verificarea fișierelor", true, (*wpJob).checkFiles},

		"plugin-install":    {"Instalarea pluginului", false, kind("plugin", (*wpJob).install)},
		"plugin-activate":   {"Activarea pluginurilor", true, kind("plugin", (*wpJob).activate)},
		"plugin-deactivate": {"Dezactivarea pluginurilor", true, kind("plugin", (*wpJob).deactivate)},
		"plugin-update":     {"Actualizarea pluginurilor", false, kind("plugin", (*wpJob).update)},
		"plugin-delete":     {"Ștergerea pluginurilor", true, kind("plugin", (*wpJob).remove)},
		"plugin-auto":       {"Actualizarea automată a pluginurilor", true, kind("plugin", (*wpJob).auto)},
		"theme-install":     {"Instalarea temei", false, kind("theme", (*wpJob).install)},
		"theme-activate":    {"Activarea temei", true, kind("theme", (*wpJob).activate)},
		"theme-update":      {"Actualizarea temelor", false, kind("theme", (*wpJob).update)},
		"theme-delete":      {"Ștergerea temelor", true, kind("theme", (*wpJob).remove)},
		"theme-auto":        {"Actualizarea automată a temelor", true, kind("theme", (*wpJob).auto)},

		"options":     {"Salvarea setărilor", true, (*wpJob).options},
		"user-add":    {"Crearea utilizatorului", true, ask("user-add")},
		"user-save":   {"Salvarea utilizatorului", true, ask("user-save")},
		"user-delete": {"Ștergerea utilizatorului", true, ask("user-delete")},
		"language":    {"Schimbarea limbii", true, (*wpJob).language},
		"lang-update": {"Actualizarea traducerilor", false, (*wpJob).updateLangs},

		"clean":   {"Curățenia bazei de date", true, ask("clean")},
		"cache":   {"Golirea cache-urilor", true, (*wpJob).flush},
		"replace": {"Căutarea și înlocuirea în baza de date", true, (*wpJob).replace},
		"cron":    {"Rularea sarcinilor programate", true, (*wpJob).runCron},

		"maintenance": {"Mentenanța", true, (*wpJob).maintenance},
		"debug":       {"Modul de depanare", true, (*wpJob).debug},
		"editor":      {"Editorul de cod", true, (*wpJob).editor},
		"core-auto":   {"Actualizarea automată a WordPress", true, (*wpJob).coreAuto},
		"real-cron":   {"Cronul serverului", true, (*wpJob).realCron},
		"salts":       {"Deconectarea tuturor", true, (*wpJob).salts},
	}
}

func kind(k string, f func(*wpJob, context.Context, string, WPOpts) error) func(*wpJob, context.Context, WPOpts) error {
	return func(j *wpJob, ctx context.Context, o WPOpts) error { return f(j, ctx, k, o) }
}

func ask(action string) func(*wpJob, context.Context, WPOpts) error {
	return func(j *wpJob, ctx context.Context, o WPOpts) error { return j.helper(ctx, action, "", o.Args) }
}

// checkWPOpts refuses what must not reach a command line.
func checkWPOpts(op string, o WPOpts, i *WPInfo) error {
	kind, verb, _ := strings.Cut(op, "-")
	if (kind == "plugin" || kind == "theme") && (verb != "install" || o.Zip == "") {
		if len(o.Items) == 0 {
			return errors.New("alege cel puțin un element din listă")
		}
		var have []WPPlugin
		if i != nil {
			have = i.Plugins
			if kind == "theme" {
				have = i.Themes
			}
		}
		for _, s := range o.Items {
			switch {
			case verb == "install":
				if !wpSlugRe.MatchString(s) {
					return errors.New("nume invalid: folosește numele din adresa de pe wordpress.org, de exemplu contact-form-7")
				}
			case !wpOnDisk.MatchString(s) || !slices.ContainsFunc(have, func(p WPPlugin) bool { return p.Slug == s }):
				return fmt.Errorf("%s nu mai e în listă: reîmprospătează pagina", s)
			}
		}
		if verb == "activate" && kind == "theme" && len(o.Items) != 1 {
			return errors.New("doar o temă poate fi activă")
		}
	}
	switch op {
	case "language":
		if !wpLangRe.MatchString(o.Lang) {
			return errors.New("limbă invalidă, de exemplu ro_RO")
		}
	case "replace":
		if !wpTextRe.MatchString(o.Old) || !wpTextRe.MatchString(o.New) {
			return errors.New("se pot înlocui adrese și căi: 3-200 de litere, cifre și semnele unei adrese web")
		}
		if o.Old == o.New {
			return errors.New("textul nou e la fel cu cel vechi")
		}
	}
	return nil
}

// StartWP begins an operation on a domain's WordPress in the background:
// "install" (a new one) or one of wpOps.
func (m *Manager) StartWP(siteID int64, host, op string, o WPOpts) (err error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if off := m.WPOff(site); off != "" {
		return errors.New(off)
	}
	if site.CMSStatus == "installing" {
		return errors.New("WordPress se instalează acum: încearcă după ce se termină")
	}
	x, ok := wpOps[op]
	if op == "install" {
		x, ok = wpOp{title: "Instalarea WordPress"}, true
		if err := o.Admin.Validate(); err != nil {
			return err
		}
	}
	if !ok {
		return errors.New("operație necunoscută")
	}
	j, err := m.newWPJob(site, host)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			j.fm.Close()
		}
	}()
	if op != "install" {
		if !m.wordPressIn(site, j.t.pub) {
			return errors.New("în " + host + " nu mai e un WordPress")
		}
		if err := checkWPOpts(op, o, j.info); err != nil {
			return err
		}
	} else if j.t.off {
		return errors.New(host + " e oprit: pornește-l întâi")
	}
	mu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return errors.New("un import, un deploy sau altă operație rulează deja pentru acest site")
	}
	j.run = &WPRun{Domain: site.Domain, Host: host, Op: op, Title: x.title, Running: true, Started: time.Now()}
	wpRuns.Store(siteID, true)
	wpLive.Store(siteID, j.out)
	j.step("Pornire")
	go func() {
		defer mu.(*sync.Mutex).Unlock()
		defer wpRuns.Delete(siteID)
		defer wpLive.Delete(siteID)
		defer j.fm.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		for m.WPRefreshing(siteID, host) && ctx.Err() == nil { // or its older list would be the last one
			time.Sleep(100 * time.Millisecond)
		}
		var err error
		if op == "install" {
			err = j.newWordPress(ctx, o.Admin)
		} else {
			err = j.work(ctx, x, o)
		}
		if o.Zip != "" {
			_ = j.fm.RemoveOne(o.Zip)
		}
		if op != "install" || err == nil {
			j.step("Citesc ce are WordPress acum")
			if lerr := j.list(ctx, x.quick); lerr != nil && err == nil {
				j.warn("lista nu a putut fi citită: %v", lerr)
				if op == "refresh" {
					err = lerr
					j.run.Warnings = nil
				}
			}
		}
		j.clean()
		j.run.Running, j.run.Ended, j.run.Output = false, time.Now(), j.out.String()
		if err != nil {
			j.run.Error = err.Error()
			log.Printf("wordpress %s %s: %v", op, host, err)
		}
		j.save()
		if op == "install" && m.Notify != nil {
			if err != nil {
				m.Notify("WordPress: instalarea a eșuat pe "+host, err.Error())
			} else {
				m.Notify("WordPress instalat: "+host, fmt.Sprintf("Administrare: %swp-admin/ (utilizator %s).", j.t.url(), o.Admin.User))
			}
		}
	}()
	return nil
}

func (j *wpJob) work(ctx context.Context, x wpOp, o WPOpts) error {
	maint := j.t.pub + "/.maintenance"
	_, was := j.fm.Stat(maint)
	j.step("Pornesc comanda")
	err := x.do(j, ctx, o)
	if j.run.Op != "maintenance" && was == nil { // WordPress's updates end it
		if _, gone := j.fm.Stat(maint); gone != nil {
			_ = j.fm.WriteText(maint, wpMaintenance)
		}
	}
	j.m.openPrivate(j.site) // the panel's backups and file manager read the new files
	if j.run.Op != "refresh" && j.run.Op != "check" {
		j.m.purgeLogged(j.site)
	}
	return err
}

// newWordPress installs WordPress in an empty domain.
func (j *wpJob) newWordPress(ctx context.Context, admin cms.Admin) error {
	if err := j.m.wpFree(j.site, j.t.host); err != nil {
		return err
	}
	j.step("Descarc și configurez WordPress")
	if err := j.m.doInstallWordPress(ctx, j.site, j.t, admin); err != nil {
		return err
	}
	if j.t.host == j.site.Domain {
		return j.m.Store.SetSiteCMS(j.site.ID, "wordpress", "ok")
	}
	return nil
}

func (j *wpJob) updateCore(ctx context.Context) error {
	j.step("Actualizez WordPress")
	err := j.try(ctx, func() error { return j.wp(ctx, "wp core update", "wp core update-db") }, nil)
	if err != nil {
		return fmt.Errorf("WordPress: %w", err)
	}
	return nil
}

func (j *wpJob) updateAll(ctx context.Context, _ WPOpts) error {
	i := j.info
	if i == nil || i.Updates() == 0 && i.LangUpdates == 0 {
		return errors.New("nu e nimic de actualizat")
	}
	var errs []error
	pick := func(l []WPPlugin) (out []string) {
		for _, p := range l {
			if p.Updatable() && wpOnDisk.MatchString(p.Slug) {
				out = append(out, p.Slug)
			}
		}
		return out
	}
	// The plugins first: their new versions are the ones made for the new
	// WordPress.
	for _, k := range []string{"plugin", "theme"} {
		l := i.Plugins
		if k == "theme" {
			l = i.Themes
		}
		if s := pick(l); len(s) > 0 {
			errs = append(errs, j.update(ctx, k, WPOpts{Items: s}))
		}
	}
	if i.Update != "" {
		errs = append(errs, j.updateCore(ctx))
	}
	errs = append(errs, j.updateLangs(ctx, WPOpts{}))
	var msgs []string
	for _, e := range errs {
		if e != nil {
			msgs = append(msgs, e.Error())
		}
	}
	if len(msgs) > 0 {
		return errors.New(strings.Join(msgs, "; "))
	}
	return nil
}

func (j *wpJob) repairCore(ctx context.Context, _ WPOpts) error {
	if j.info == nil || !wpVerRe.MatchString(j.info.Version) || !wpLangRe.MatchString(j.info.Package) {
		return errors.New("nu știu ce versiune e instalată: reîmprospătează lista")
	}
	j.step("Pun din nou fișierele WordPress %s", j.info.Version)
	return j.wp(ctx, "wp core download --force --skip-content --version="+j.info.Version+" --locale="+j.info.Package+safeMode)
}

func (j *wpJob) checkFiles(ctx context.Context, _ WPOpts) error {
	j.step("Compar fișierele cu cele de pe wordpress.org")
	if err := j.wp(ctx, "wp core verify-checksums"+safeMode); err != nil {
		j.warn("fișierele WordPress diferă de cele originale: vezi mai jos care; „Reinstalează fișierele” le pune la loc")
	}
	if strings.Contains(j.out.String(), "should not exist") {
		j.warn("în directoarele WordPress sunt fișiere care nu fac parte din el („should not exist”, mai jos): uită-te la ele, pot fi ale unui atacator")
	}
	if err := j.wp(ctx, "wp plugin verify-checksums --all"+safeMode); err != nil {
		j.warn("unele pluginuri diferă de cele de pe wordpress.org sau nu sunt acolo (cele cumpărate nu pot fi verificate): vezi mai jos")
	}
	return nil
}

// each runs f for every item and goes on after a failure.
func (j *wpJob) each(ctx context.Context, doing string, items []string, f func(string) error) error {
	var bad []string
	for n, s := range items {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(items) > 1 {
			j.step("%s %s (%d din %d)", doing, s, n+1, len(items))
		} else {
			j.step("%s %s", doing, s)
		}
		if err := f(s); err != nil {
			bad = append(bad, s+": "+err.Error())
		}
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "; "))
	}
	return nil
}

func (j *wpJob) install(ctx context.Context, k string, o WPOpts) error {
	what, old, kept := "", "", ""
	act := " --activate"
	if o.Zip != "" {
		f, err := j.fm.Open(o.Zip)
		if err != nil {
			return err
		}
		slug, err := zipSlug(f)
		f.Close()
		if err != nil {
			return err
		}
		if err := j.prepare(ctx); err != nil {
			return err
		}
		if err := j.fm.Rename(o.Zip, j.tmp+"/pachet.zip"); err != nil {
			return err
		}
		if err := j.fm.Chmod(j.tmp+"/pachet.zip", 0o664); err != nil {
			return err
		}
		what = `"$HOME/` + j.tmp + `/pachet.zip" --force`
		// Without the other plugins: a paid one may answer every download,
		// also this one, with its demand for a licence.
		what += safeMode
		if act = ""; wpOnDisk.MatchString(slug) {
			act = "\nwp " + k + " activate '" + slug + "'"
		} else if o.Activate {
			return errors.New("arhiva trebuie să aibă pluginul sau tema într-un director, ca arhivele de pe wordpress.org")
		}
		if j.info != nil && wpOnDisk.MatchString(slug) {
			have := j.info.Plugins
			if k == "theme" {
				have = j.info.Themes
			}
			if slices.ContainsFunc(have, func(p WPPlugin) bool { return p.Slug == slug }) {
				if err := j.keep(ctx, k, slug); err != nil {
					return err
				}
				kept = slug
			}
		}
		j.step("Instalez arhiva")
	} else {
		what = o.Items[0]
		j.step("Instalez %s", what)
	}
	before := ""
	if j.info != nil {
		old = j.info.Theme().Slug
		for _, p := range j.info.Plugins {
			if p.Active {
				before += "|" + p.Slug + "|"
			}
		}
	}
	back := func() error { return j.putBack(ctx, k, kept) }
	if !o.Activate || k == "plugin" && strings.Contains(before, "|"+kept+"|") {
		if kept == "" {
			back = nil
		}
		return j.try(ctx, func() error { return j.wp(ctx, "wp "+k+" install "+what) }, back)
	}
	undo := func() error { // what was not active before
		if kept != "" {
			if err := back(); err != nil {
				return err
			}
		}
		if k == "theme" {
			if !wpOnDisk.MatchString(old) {
				return errors.New("tema de dinainte nu e cunoscută")
			}
			return j.wp(ctx, "wp theme activate '"+old+"'"+safeMode)
		}
		if err := j.list(ctx, true); err != nil {
			return err
		}
		n := 0
		for _, p := range j.info.Plugins {
			if p.Active && !strings.Contains(before, "|"+p.Slug+"|") && wpOnDisk.MatchString(p.Slug) {
				if err := j.wp(ctx, "wp plugin deactivate '"+p.Slug+"'"+safeMode); err != nil {
					return err
				}
				n++
			}
		}
		if n == 0 {
			return errors.New("pluginul era deja activ: dezactivează-l din listă")
		}
		return nil
	}
	return j.try(ctx, func() error { return j.wp(ctx, strings.Split("wp "+k+" install "+what+act, "\n")...) }, undo)
}

func (j *wpJob) activate(ctx context.Context, k string, o WPOpts) error {
	old := ""
	if j.info != nil {
		old = j.info.Theme().Slug
	}
	return j.each(ctx, "Activez", o.Items, func(s string) error {
		return j.try(ctx, func() error { return j.wp(ctx, "wp "+k+" activate '"+s+"'") }, func() error {
			if k == "plugin" {
				return j.wp(ctx, "wp plugin deactivate '"+s+"'"+safeMode)
			}
			if !wpOnDisk.MatchString(old) {
				return errors.New("tema de dinainte nu e cunoscută")
			}
			return j.wp(ctx, "wp theme activate '"+old+"'"+safeMode)
		})
	})
}

func (j *wpJob) deactivate(ctx context.Context, k string, o WPOpts) error {
	return j.each(ctx, "Dezactivez", o.Items, func(s string) error {
		if err := j.wp(ctx, "wp "+k+" deactivate '"+s+"'"); err == nil {
			return nil
		}
		// A broken plugin stops its own deactivation too.
		return j.wp(ctx, "wp "+k+" deactivate '"+s+"'"+safeMode)
	})
}

// update keeps a copy of each plugin until the site proved that it works with
// the new version.
func (j *wpJob) update(ctx context.Context, k string, o WPOpts) error {
	if err := j.prepare(ctx); err != nil {
		return err
	}
	return j.each(ctx, "Actualizez", o.Items, func(s string) error {
		if j.locked(k, s) {
			return errors.New(wpNoLicence)
		}
		if err := j.keep(ctx, k, s); err != nil {
			return err
		}
		err := j.try(ctx, func() error { return j.wp(ctx, "wp "+k+" update '"+s+"'") }, func() error { return j.putBack(ctx, k, s) })
		if err != nil && wpLicenceRe.MatchString(err.Error()) {
			return fmt.Errorf("%s (răspunsul primit: %w)", wpNoLicence, err)
		}
		return err
	})
}

// wpLicenceRe is how the sellers of paid plugins refuse a download. WPBakery
// answers: Malformed URL: "key"" is required.
var wpLicenceRe = regexp.MustCompile(`(?i)licen[cs]e|purchase code|"key"+ is required|valid URL was not provided`)

const wpNoLicence = "e plătit și nu are o licență activă pe acest site, așa că vânzătorul nu dă versiunea nouă. Activează licența în wp-admin sau urcă arhiva .zip cu versiunea nouă la „Adaugă”: înlocuiește versiunea veche și setările rămân"

// locked reports whether WordPress said that the new version needs a licence.
func (j *wpJob) locked(k, slug string) bool {
	if j.info == nil {
		return false
	}
	l := j.info.Plugins
	if k == "theme" {
		l = j.info.Themes
	}
	return slices.ContainsFunc(l, func(p WPPlugin) bool { return p.Slug == slug && p.Locked })
}

// wpKept is where a plugin or a theme is, and its copy.
func (j *wpJob) wpKept(k, s string) (at, copied string) {
	return "wp-content/" + k + "s/" + s, `"$HOME/` + j.tmp + `/vechi/` + s + `"`
}

func (j *wpJob) keep(ctx context.Context, k, s string) error {
	at, copied := j.wpKept(k, s)
	if err := j.wp(ctx, "mkdir -p \"$HOME/"+j.tmp+"/vechi\"", "if [ -d '"+at+"' ] && [ ! -L '"+at+"' ]; then cp -a '"+at+"' "+copied+"; fi"); err != nil {
		return fmt.Errorf("copia versiunii de acum: %w", err)
	}
	return nil
}

func (j *wpJob) putBack(ctx context.Context, k, s string) error {
	at, copied := j.wpKept(k, s)
	return j.wp(ctx, "[ -d "+copied+" ]", "rm -rf '"+at+"'", "mv "+copied+" '"+at+"'")
}

// zipSlug is the directory in a plugin's or theme's archive. Sellers also
// give archives that hold the plugin's own archive next to its manual.
func zipSlug(f *os.File) (string, error) {
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	z, err := zip.NewReader(f, fi.Size())
	if err != nil {
		return "", errors.New("fișierul nu e o arhivă .zip întreagă")
	}
	slug, inner, php := "", "", false
	for _, e := range z.File {
		top, rest, _ := strings.Cut(e.Name, "/")
		if top == "__MACOSX" || top == "" {
			continue
		}
		if strings.HasSuffix(strings.ToLower(e.Name), ".zip") && strings.Count(rest, "/") == 0 {
			inner = path.Base(e.Name)
		}
		if name := strings.ToLower(rest); !strings.Contains(name, "/") && (strings.HasSuffix(name, ".php") || name == "style.css") {
			slug, php = top, true
		} else if rest == "" && strings.HasSuffix(strings.ToLower(top), ".php") {
			php = true
		}
	}
	if !php && inner != "" {
		return "", fmt.Errorf("arhiva e pachetul întreg de la vânzător: despacheteaz-o pe calculator și urcă arhiva dinăuntru, %s", inner)
	}
	return slug, nil
}

func (j *wpJob) remove(ctx context.Context, k string, o WPOpts) error {
	return j.each(ctx, "Șterg", o.Items, func(s string) error {
		if k == "theme" {
			return j.wp(ctx, "wp theme delete '"+s+"'")
		}
		return j.wp(ctx, "wp plugin uninstall '"+s+"' --deactivate")
	})
}

func (j *wpJob) auto(ctx context.Context, k string, o WPOpts) error {
	verb, doing := "disable", "Opresc actualizarea automată pentru"
	if o.On {
		verb, doing = "enable", "Pornesc actualizarea automată pentru"
	}
	return j.each(ctx, doing, o.Items, func(s string) error {
		return j.wp(ctx, "wp "+k+" auto-updates "+verb+" '"+s+"'"+map[bool]string{true: " --disabled-only", false: " --enabled-only"}[o.On])
	})
}

func (j *wpJob) options(ctx context.Context, o WPOpts) error {
	j.step("Salvez setările")
	if err := j.helper(ctx, "options", "", o.Args); err != nil {
		return err
	}
	// WordPress itself can't write .htaccess from the command line.
	opts, _ := o.Args["options"].(map[string]string)
	if opts["permalink_structure"] == "" {
		return nil
	}
	p := j.t.pub + "/.htaccess"
	src, err := j.fm.ReadText(p)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if strings.Contains(src, "RewriteRule . /index.php") {
		return nil
	}
	// From the command line WordPress leaves its block empty.
	if src = strings.TrimSpace(wpBlockRe.ReplaceAllString(src, "")); src != "" {
		src += "\n\n"
	}
	if err := j.fm.WriteText(p, src+wpHtaccess); err != nil {
		return err
	}
	return j.m.OLS.Reload() // it reads these files at start
}

var wpBlockRe = regexp.MustCompile(`(?s)# BEGIN WordPress\n.*?# END WordPress\n?`)

func (j *wpJob) language(ctx context.Context, o WPOpts) error {
	if o.Lang == "en_US" {
		return j.wp(ctx, "wp site switch-language en_US")
	}
	j.step("Descarc traducerile")
	if err := j.wp(ctx, "wp language core install "+o.Lang, "wp site switch-language "+o.Lang); err != nil {
		return err
	}
	// Many plugins have no translation: that is not a failure.
	for _, k := range []string{"plugin", "theme"} {
		if err := j.wp(ctx, "wp language "+k+" install --all "+o.Lang); err != nil {
			log.Printf("wordpress %s: %v", j.t.host, err)
		}
	}
	return nil
}

func (j *wpJob) updateLangs(ctx context.Context, _ WPOpts) error {
	j.step("Actualizez traducerile")
	return j.wp(ctx, "wp language core update", "wp language plugin update --all", "wp language theme update --all")
}

func (j *wpJob) flush(ctx context.Context, _ WPOpts) error {
	return j.wp(ctx, "wp cache flush", "wp transient delete --expired", "wp rewrite flush")
}

func (j *wpJob) runCron(ctx context.Context, _ WPOpts) error {
	return j.wp(ctx, "wp cron event run --due-now")
}

func (j *wpJob) replace(ctx context.Context, o WPOpts) error {
	j.step("Caut %s", o.Old)
	c := "wp search-replace '" + o.Old + "' '" + o.New + "' --all-tables-with-prefix --skip-columns=guid --report-changed-only"
	if !o.On {
		return j.wp(ctx, c+" --dry-run")
	}
	return j.wp(ctx, c, "wp cache flush")
}

// WordPress ignores the file ten minutes after the time in it.
const wpMaintenance = "<?php $upgrading = time();\n"

func (j *wpJob) maintenance(_ context.Context, o WPOpts) error {
	p := j.t.pub + "/.maintenance"
	if o.On {
		j.maintenancePage()
		return j.fm.WriteText(p, wpMaintenance)
	}
	if err := j.fm.Remove(p); err != nil {
		return err
	}
	if page := j.t.pub + wpMaintPage; j.ownMaintPage(page) {
		return j.fm.Remove(page)
	}
	return nil
}

// WordPress shows this file instead of its own line of text.
const (
	wpMaintPage = "/wp-content/maintenance.php"
	wpMaintMark = "<?php // hpanel: pagina de mentenanță\n"
	wpMaintHead = `http_response_code(503);
header('Content-Type: text/html; charset=utf-8');
header('Retry-After: 600');
header('Cache-Control: no-store');
header('X-LiteSpeed-Cache-Control: no-cache');
?>
`
)

//go:embed maintenance.html
var maintenanceHTML string

// maintenancePage puts the page in place, unless the site has one of its own.
// Without it WordPress still answers, with its plain text.
func (j *wpJob) maintenancePage() {
	p := j.t.pub + wpMaintPage
	if _, err := j.fm.Stat(p); err == nil && !j.ownMaintPage(p) {
		return
	}
	page := wpMaintMark + wpMaintHead + strings.ReplaceAll(maintenanceHTML, "{{domain}}", html.EscapeString(j.t.host))
	if err := j.fm.WriteText(p, page); err != nil {
		log.Printf("%s: pagina de mentenanță: %v", j.t.host, err)
	}
}

func (j *wpJob) ownMaintPage(p string) bool {
	s, err := j.fm.ReadText(p)
	return err == nil && strings.HasPrefix(s, wpMaintMark)
}

// constants changes wp-config.php. The panel does it: the site's own PHP
// can't write that file.
func (j *wpJob) constants(set ...wpimport.Constant) error {
	p := j.t.pub + "/wp-config.php"
	src, err := j.fm.ReadText(p)
	if err != nil {
		return fmt.Errorf("wp-config.php: %w", err)
	}
	now, err := wpimport.SetConstants(src, set)
	if err != nil || now == src {
		return err
	}
	return writeEnv(j.site.ID, j.fm, p, now)
}

func phpBool(on bool) string { return map[bool]string{true: "true", false: "false"}[on] }

// debugLog is outside the served directory.
func (j *wpJob) debugLog() string {
	return path.Join(j.m.OLS.SiteRoot(j.site.Domain), "logs", "wordpress-"+j.t.host+".log")
}

func (j *wpJob) debug(_ context.Context, o WPOpts) error {
	set := []wpimport.Constant{{Name: "WP_DEBUG", Value: phpBool(o.On)}, {Name: "WP_DEBUG_DISPLAY", Value: "false"}, {Name: "WP_DEBUG_LOG", Value: "false"}}
	if o.On {
		set[2].Value = wpimport.PHPString(j.debugLog())
	}
	return j.constants(set...)
}

func (j *wpJob) editor(_ context.Context, o WPOpts) error {
	return j.constants(wpimport.Constant{Name: "DISALLOW_FILE_EDIT", Value: phpBool(!o.On)})
}

func (j *wpJob) coreAuto(_ context.Context, o WPOpts) error {
	v, ok := map[string]string{"minor": "'minor'", "true": "true", "false": "false"}[o.New]
	if !ok {
		return errors.New("alege ce se actualizează automat")
	}
	return j.constants(wpimport.Constant{Name: "WP_AUTO_UPDATE_CORE", Value: v})
}

func (j *wpJob) salts(_ context.Context, _ WPOpts) error {
	var set []wpimport.Constant
	for _, k := range cms.SaltNames {
		set = append(set, wpimport.Constant{Name: k, Value: wpimport.PHPString(cms.Salt())})
	}
	return j.constants(set...)
}

func wpCronCmd(dir string) string { return "cd '" + dir + "' && php wp-cron.php > /dev/null" }

// WPRealCron reports whether the server's cron runs a WordPress's tasks.
func (m *Manager) WPRealCron(siteID int64, dir string) bool {
	jobs, _ := m.Store.CronJobs(siteID)
	return slices.ContainsFunc(jobs, func(j store.CronJob) bool { return j.Enabled && j.Command == wpCronCmd(dir) })
}

func (j *wpJob) realCron(_ context.Context, o WPOpts) error {
	if !o.On { // visits start the tasks again before cron stops
		if err := j.constants(wpimport.Constant{Name: "DISABLE_WP_CRON", Value: "false"}); err != nil {
			return err
		}
		return j.m.dropWPCron(j.site.ID, j.t.pub)
	}
	if !j.m.WPRealCron(j.site.ID, j.t.pub) {
		if err := j.m.dropWPCron(j.site.ID, j.t.pub); err != nil { // one that is off
			return err
		}
		if err := j.m.AddCronJob(j.site.ID, "*/5 * * * *", wpCronCmd(j.t.pub)); err != nil {
			return err
		}
	}
	return j.constants(wpimport.Constant{Name: "DISABLE_WP_CRON", Value: "true"})
}

// dropWPCron deletes the cron job of a WordPress that is gone.
func (m *Manager) dropWPCron(siteID int64, dir string) error {
	jobs, err := m.Store.CronJobs(siteID)
	if err != nil {
		return err
	}
	for _, x := range jobs {
		if x.Command == wpCronCmd(dir) {
			if err := m.DeleteCronJob(siteID, x.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// moveWPCron follows a WordPress whose directory was moved.
func (m *Manager) moveWPCron(siteID int64, from, to string) {
	if !m.WPRealCron(siteID, from) {
		return
	}
	err := m.dropWPCron(siteID, from)
	if err == nil {
		err = m.AddCronJob(siteID, "*/5 * * * *", wpCronCmd(to))
	}
	if err != nil {
		log.Printf("site %d: cron WordPress: %v", siteID, err)
	}
}

// wpLoginTTL is how long a login link waits to be opened.
const wpLoginTTL = time.Minute

// WPLogin makes a link that opens WordPress's administration as one of its
// users, once. The link is a file with a secret name that deletes itself
// before it does anything, and that no longer works after a minute. Who can
// ask for it can change the site's files anyway.
func (m *Manager) WPLogin(siteID int64, host string, user int64) (string, error) {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return "", err
	}
	t, err := m.wpTarget(site, host, false)
	if err != nil {
		return "", err
	}
	if off := m.WPOff(site); off != "" {
		return "", errors.New(off)
	}
	if t.off {
		return "", errors.New(host + " e oprit: pornește-l întâi")
	}
	if !m.wordPressIn(site, t.pub) {
		return "", errors.New("în " + host + " nu mai e un WordPress")
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return "", err
	}
	defer fm.Close()
	name := "hpanel-login-" + auth.RandomToken(24) + ".php"
	if err := fm.WriteText(t.pub+"/"+name, fmt.Sprintf(wpLoginFile, time.Now().Add(wpLoginTTL).Unix(), user)); err != nil {
		return "", err
	}
	time.AfterFunc(wpLoginTTL+5*time.Second, func() {
		if fm, err := files.Open(m.OLS.SiteRoot(site.Domain)); err == nil {
			defer fm.Close()
			if _, err := fm.Stat(t.pub + "/" + name); err == nil {
				_ = fm.RemoveOne(t.pub + "/" + name)
			}
		}
	})
	return t.url() + name, nil
}

const wpLoginFile = `<?php
// hpanel: conectare o singură dată.
if (!@unlink(__FILE__) || time() > %d) { http_response_code(403); exit('Linkul nu mai e valabil.'); }
require __DIR__ . '/wp-load.php';
nocache_headers();
$hp_user = get_user_by('id', %d);
if (!$hp_user) { wp_die('Utilizatorul nu mai există.'); }
wp_set_current_user($hp_user->ID);
wp_set_auth_cookie($hp_user->ID, false);
do_action('wp_login', $hp_user->user_login, $hp_user);
wp_safe_redirect(admin_url());
exit;
`
