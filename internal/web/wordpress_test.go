package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cms"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// wpEnv is a site with a WordPress whose WP-CLI is a fake.
type wpEnv struct {
	*env
	mu       sync.Mutex
	scripts  []string
	in       []string // what the helper was asked
	info     sites.WPInfo
	down     bool   // the site answers 500
	badZip   bool   // the uploaded version breaks the site
	paid     bool   // bun's seller wants a licence
	noCLI    string // file that stops WordPress in WP-CLI
	noDirect bool   // and in direct.php
}

var wpTmpRe = regexp.MustCompile(`tmp/wp-cli-\d+`)

func newWPEnv(t *testing.T) *wpEnv {
	l := &wpEnv{env: newEnv(t)}
	l.info = sites.WPInfo{Version: "7.2", Locale: "ro_RO", Package: "en_US", UserCount: 2,
		Plugins: []sites.WPPlugin{{Slug: "bun", Name: "Bun <b>", Version: "1.0", New: "2.0", Active: true}, {Slug: "rau", Name: "Rau", Version: "1"}, {Slug: "scump", Name: "Scump", New: "9", Locked: true}},
		Themes:  []sites.WPPlugin{{Slug: "tema", Name: "Tema", Active: true}, {Slug: "alta", Name: "Alta"}},
		Users:   []sites.WPUser{{ID: 1, Login: "sefu", Role: "administrator"}, {ID: 2, Login: "ana", Role: "editor"}},
		Roles:   []sites.WPRole{{Key: "administrator", Name: "Administrator"}, {Key: "editor", Name: "Editor"}},
		Options: map[string]string{"blogname": "Site <i>", "admin_email": "a@b.ro", "default_role": "editor", "permalink_structure": "/%postname%/"}}
	m := l.srv.Sites
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "wp-cli.phar"), []byte("phar"), 0o644) // fresh: not downloaded
	m.WPCLI = &cms.WPCLI{Dir: dir, URL: "http://127.0.0.1:1/"}
	m.RunSite = func(_ context.Context, s *store.Site, script string, out io.Writer) error {
		if len(script) > 2500 {
			t.Errorf("script of %d bytes", len(script))
		}
		if err := exec.Command("bash", "-n", "-c", script).Run(); err != nil {
			t.Errorf("script: %v\n%s", err, script)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		tmp := filepath.Join(l.root, s.Domain, wpTmpRe.FindString(script))
		if l.noCLI != "" && strings.Contains(script, `helper.php" info`) && !strings.Contains(script, "--skip-") || l.noDirect && strings.Contains(script, `direct.php" `) {
			fmt.Fprintln(out, "Uncaught TypeError: array_merge() null given in "+l.noCLI+":433\nStack trace:")
			return fmt.Errorf("cod 1")
		}
		if strings.Contains(script, `helper.php" info`) || strings.Contains(script, `"$PWD" info`) {
			b, _ := json.Marshal(l.info)
			return os.WriteFile(filepath.Join(tmp, "out.json"), b, 0o644)
		}
		l.scripts = append(l.scripts, script)
		if strings.Contains(script, "helper.php") {
			b, _ := os.ReadFile(filepath.Join(tmp, "in.json"))
			l.in = append(l.in, string(b))
		}
		switch {
		case strings.Contains(script, "activate 'rau'") && !strings.Contains(script, "deactivate"):
			l.down = true
		case strings.Contains(script, "deactivate 'rau'"):
			l.down = false
		case strings.Contains(script, "pachet.zip") && l.badZip:
			l.down = true
		case strings.Contains(script, "mv \"$HOME"):
			l.down = false
		case strings.Contains(script, "update 'bun'") && l.paid:
			fmt.Fprintln(out, "Warning: Malformed URL: \"key\"\" is required\nError: No plugins updated.")
			return fmt.Errorf("cod 1")
		case strings.Contains(script, "install lipsa"):
			fmt.Fprintln(out, "Warning: lipsa: Plugin not found.\nError: No plugins installed.")
			return fmt.Errorf("cod 1")
		}
		return nil
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.down {
			w.WriteHeader(500)
		}
	}))
	t.Cleanup(web.Close)
	m.WebAddr = strings.TrimPrefix(web.URL, "http://")
	l.login()
	l.get("/sites")
	l.post("/sites", url.Values{"domain": {"wp.ro"}, "kind": {"php"}})
	const d = "wp.ro/public_html/wp.ro/"
	l.put(d+"wp-config.php", "<?php\ndefine('DB_NAME', 'x');\ndefine('AUTH_KEY', 'veche');\nrequire_once ABSPATH . 'wp-settings.php';\n")
	l.put(d+"wp-includes/version.php", "<?php $wp_version = '7.2';")
	l.put(d+"wp-login.php", "<?php")
	l.put(d+"wp-load.php", "<?php")
	return l
}

func (l *wpEnv) page(tab string) string {
	_, b := l.get("/sites/1/wordpress?host=wp.ro&tab=" + tab)
	return b
}

func (l *wpEnv) idle() {
	l.t.Helper()
	for range 800 {
		_, a := l.get("/sites/1/wordpress/state")
		_, b := l.get("/sites/1/wordpress/state?host=wp.ro")
		if strings.Contains(a, `"running":false`) && strings.Contains(b, `"running":false`) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	l.t.Fatal("still running")
}

// op runs an operation and returns what the panel said, the page after it and
// the commands.
func (l *wpEnv) op(op string, v url.Values) (body, ran string) {
	l.t.Helper()
	l.idle()
	l.mu.Lock()
	l.scripts, l.in = nil, nil
	l.mu.Unlock()
	v.Set("host", "wp.ro")
	_, body = l.post("/sites/1/wordpress/"+op, v)
	l.idle()
	body += l.page("overview")
	l.mu.Lock()
	defer l.mu.Unlock()
	return body, strings.Join(l.scripts, "\n") + strings.Join(l.in, "\n")
}

func TestWordPressPages(t *testing.T) {
	l := newWPEnv(t)
	if _, b := l.get("/sites/1"); !strings.Contains(b, `href="/sites/1/wordpress"`) {
		t.Error("no link in the site's menu")
	}
	if b := l.page(""); !strings.Contains(b, "data-poll") {
		t.Error("the first list is not awaited")
	}
	l.idle()
	for tab, want := range map[string]string{"overview": "1 de actualizat", "plugins": "Bun &lt;b&gt;", "themes": "Alta", "users": "Trec la sefu", "settings": "Site &lt;i&gt;", "tools": "Fă o probă", "access": "Toată lumea"} {
		if b := l.page(tab); !strings.Contains(b, want) || !strings.Contains(b, "</html>") {
			_, b, _ = strings.Cut(b, `aria-label="WordPress"`)
			t.Errorf("%s:\n%s", tab, b)
		}
	}
	// A site that can't have WordPress.
	l.post("/sites", url.Values{"domain": {"s.ro"}, "kind": {"static"}})
	if _, b := l.get("/sites/2/wordpress"); !strings.Contains(b, "doar în site-uri PHP") {
		t.Error("static site")
	}
}

func TestWordPressOps(t *testing.T) {
	l := newWPEnv(t)
	l.page("")
	for _, c := range []struct {
		op   string
		v    url.Values
		want string // in the commands
		says string
	}{
		{"plugin-deactivate", url.Values{"item": {"bun"}}, "wp plugin deactivate 'bun'", "gata la"},
		{"plugin-auto", url.Values{"item": {"bun", "rau"}, "only": {"rau"}, "on": {"1"}}, "auto-updates enable 'rau'", "gata la"},
		{"plugin-install", url.Values{"slug": {"https://wordpress.org/plugins/Contact-Form-7/"}}, "wp plugin install contact-form-7 ", "gata la"},
		{"plugin-install", url.Values{"slug": {"lipsa"}}, "", "a eșuat: lipsa: Plugin not found."},
		{"plugin-install", url.Values{"slug": {"x; rm -rf ~"}}, "", "nume invalid"},
		{"plugin-delete", url.Values{"item": {"../../x"}}, "", "nu mai e în listă"},
		{"plugin-delete", url.Values{}, "", "alege cel puțin"},
		{"theme-delete", url.Values{"only": {"alta"}}, "wp theme delete 'alta'", "gata la"},
		{"language", url.Values{"lang": {"ro_RO; id"}}, "", "limbă invalidă"},
		{"replace", url.Values{"old": {"http://vechi.ro"}, "new": {"https://wp.ro"}}, "--dry-run", "gata la"},
		{"replace", url.Values{"old": {"a' b"}, "new": {"https://wp.ro"}}, "", "se pot înlocui"},
		{"clean", url.Values{}, "", "alege ce se șterge"},
		{"user-save", url.Values{"user": {"2"}, "email": {"x@y.ro"}, "role": {"editor"}, "pass": {"scurt"}}, "", "cel puțin 10"},
		{"rm", url.Values{}, "", "operație necunoscută"},
	} {
		body, ran := l.op(c.op, c.v)
		if !strings.Contains(body, c.says) || !strings.Contains(ran, c.want) || c.want == "" && strings.Contains(ran, "rm -rf ~") {
			t.Errorf("%s %v: no %q or %q\n%s", c.op, c.v, c.says, c.want, ran)
		}
	}

	// A password reaches the helper in a file that does not stay.
	_, ran := l.op("user-add", url.Values{"login": {"ion"}, "email": {"i@y.ro"}, "role": {"editor"}, "pass": {"foarte-secreta-1"}})
	if strings.Count(ran, "foarte-secreta-1") != 1 || !strings.Contains(ran, `"login":"ion"`) {
		t.Error(ran)
	}
	if left, _ := filepath.Glob(filepath.Join(l.root, "wp.ro/tmp/wp-cli-*")); len(left) > 0 {
		t.Error("left behind:", left)
	}

	// wp-config.php is changed by the panel.
	l.op("editor", url.Values{"on": {"0"}})
	l.op("salts", url.Values{})
	l.op("real-cron", url.Values{"on": {"1"}})
	src := l.read("wp.ro/public_html/wp.ro/wp-config.php")
	if !strings.Contains(src, "'DISALLOW_FILE_EDIT', true") || !strings.Contains(src, "'DISABLE_WP_CRON', true") || strings.Contains(src, "veche") {
		t.Error(src)
	}
	if js, _ := l.srv.Store.CronJobs(1); len(js) != 1 {
		t.Error("cron:", js)
	}
	l.op("real-cron", url.Values{"on": {"0"}})
	if js, _ := l.srv.Store.CronJobs(1); len(js) != 0 {
		t.Error("cron stays:", js)
	}

	// Settings, with the rewrite rules that permalinks need.
	o := url.Values{"blogname": {"Nou"}, "admin_email": {"a@b.ro"}, "date_format": {"d.m.Y"}, "time_format": {"H:i"}, "posts_per_page": {"5"}, "start_of_week": {"1"}, "permalink_structure": {"/%postname%/"}}
	l.put("wp.ro/public_html/wp.ro/.htaccess", "# al meu\n# BEGIN WordPress\n# END WordPress\n")
	if _, ran := l.op("options", o); !strings.Contains(ran, `"blogname":"Nou"`) || !strings.Contains(ran, `"users_can_register":"0"`) {
		t.Error(ran)
	}
	if h := l.read("wp.ro/public_html/wp.ro/.htaccess"); !strings.Contains(h, "# al meu") || strings.Count(h, "BEGIN WordPress") != 1 || !strings.Contains(h, "/index.php [L]") {
		t.Error(h)
	}
	o.Set("posts_per_page", "0")
	if b, _ := l.op("options", o); !strings.Contains(b, "valoare invalidă") {
		t.Error("0 posts accepted")
	}
}

func TestWordPressMaintenance(t *testing.T) {
	l := newWPEnv(t)
	l.page("")
	const pub, page = "wp.ro/public_html/wp.ro/", "wp.ro/public_html/wp.ro/wp-content/maintenance.php"
	l.put(pub+"wp-content/index.php", "<?php")
	l.op("maintenance", url.Values{"on": {"1"}})
	p := l.read(page)
	for _, want := range []string{"http_response_code(503)", "Revenim imediat", ">wp.ro<"} {
		if !strings.Contains(p, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if strings.Contains(p, "<script") || strings.Contains(p, "{{") || strings.Contains(p, "public_html") {
		t.Error(p)
	}
	l.op("maintenance", url.Values{"on": {"0"}})
	for _, f := range []string{page, pub + ".maintenance"} {
		if _, err := os.Stat(filepath.Join(l.root, f)); err == nil {
			t.Error("stays:", f)
		}
	}

	// The site's own page is neither replaced nor deleted.
	l.put(page, "<?php echo 'a mea';")
	l.op("maintenance", url.Values{"on": {"1"}})
	l.op("maintenance", url.Values{"on": {"0"}})
	if p := l.read(page); p != "<?php echo 'a mea';" {
		t.Error(p)
	}
}

// A plugin that breaks the site is turned off again.
func TestWordPressUndo(t *testing.T) {
	l := newWPEnv(t)
	l.page("")
	body, ran := l.op("plugin-activate", url.Values{"item": {"rau"}})
	if !strings.Contains(body, "schimbarea a fost anulată") || !strings.Contains(ran, "wp plugin deactivate 'rau' --skip-plugins") || l.down {
		t.Errorf("%s", ran)
	}
}

// sender uploads an archive with these files as a plugin.
func (l *wpEnv) sender() func(name string, files ...string) string {
	return func(name string, files ...string) string {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		_, p := l.get("/sites/1/wordpress?host=wp.ro&tab=plugins")
		for k, v := range map[string]string{"csrf": csrfRe.FindStringSubmatch(p)[1], "host": "wp.ro", "tab": "plugins", "activate": "1"} {
			w.WriteField(k, v)
		}
		f, _ := w.CreateFormFile("file", name)
		z := zip.NewWriter(f)
		for _, n := range files {
			z.Create(n)
		}
		z.Close()
		w.Close()
		resp, err := l.c.Post(l.url+"/sites/1/wordpress/plugin-install", w.FormDataContentType(), &b)
		if err != nil {
			l.t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return string(out)
	}
}

func TestWordPressUpload(t *testing.T) {
	l := newWPEnv(t)
	l.page("")
	l.idle()
	send := l.sender()
	if b := send("x.php"); !strings.Contains(b, "alege arhiva .zip") {
		t.Error("not a zip")
	}
	send("x.zip", "nou/nou.php")
	l.idle()
	l.mu.Lock()
	ran := strings.Join(l.scripts, "\n")
	l.mu.Unlock()
	if !strings.Contains(ran, `/pachet.zip" --force --skip-plugins`) || !strings.Contains(ran, "activate 'nou'") {
		t.Error(ran)
	}
	if left, _ := filepath.Glob(filepath.Join(l.root, "wp.ro/tmp/*.zip")); len(left) > 0 {
		t.Error(left)
	}
}

// Uploading a version over an active plugin goes back when it breaks the site.
func TestWordPressUploadOver(t *testing.T) {
	l := newWPEnv(t)
	l.page("")
	l.idle()
	send := l.sender()
	send("full.zip", "pachet/js_composer.zip", "pachet/manual.pdf")
	l.idle()
	if b := l.page("overview"); !strings.Contains(b, "urcă arhiva dinăuntru, js_composer.zip") {
		t.Error("the seller's whole package")
	}
	l.badZip = true
	send("bun.zip", "bun/bun.php", "bun/lib/x.php")
	l.idle()
	ran := strings.Join(l.scripts, "\n")
	if b := l.page("overview"); !strings.Contains(b, "schimbarea a fost anulată") || !strings.Contains(ran, "cp -a 'wp-content/plugins/bun'") || l.down {
		t.Error(ran)
	}
}

func TestWordPressLicence(t *testing.T) {
	l := newWPEnv(t)
	l.paid = true
	l.page("")
	if b, _ := l.op("plugin-update", url.Values{"item": {"bun"}}); !strings.Contains(b, "nu are o licență activă") || !strings.Contains(b, "is required") {
		t.Error("the seller's answer is not explained")
	}
	if b, ran := l.op("plugin-update", url.Values{"item": {"scump"}}); !strings.Contains(b, "nu are o licență activă") || strings.Contains(ran, "update 'scump'") {
		t.Error(ran)
	}
}

func TestWordPressAccess(t *testing.T) {
	l := newWPEnv(t)
	set := func(op string, v url.Values) string {
		v.Set("host", "wp.ro")
		v.Set("tab", "access")
		_, b := l.post("/sites/1/wordpress/"+op, v)
		return b
	}
	vhost := func() string { return l.conff("vhosts/site_wp_ro.conf") }
	if b := set("access", url.Values{"only": {"1"}}); !strings.Contains(b, "adaugă întâi") || strings.Contains(vhost(), "wp-login") {
		t.Error("an empty list shuts everyone out")
	}
	for _, bad := range []string{"", "x", "0.0.0.0/0", "1.2.3.4\n}", "10.0.0.0/4"} {
		set("access-add", url.Values{"ip": {bad}})
	}
	if a := l.srv.Sites.WPAccess(1, "wp.ro"); len(a.List) != 0 {
		t.Error(a)
	}
	set("access-add", url.Values{"ip": {"203.0.113.7"}, "note": {"Ana <b>"}})
	set("access-add", url.Values{"ip": {"198.51.100.0/24"}})
	if strings.Contains(vhost(), "wp-login") {
		t.Error("the list works before it is turned on")
	}
	l.srv.Store.BanIP("203.0.113.7", time.Time{}, "test")
	b := set("access", url.Values{"only": {"1"}})
	if !strings.Contains(b, "nu e în listă") || !strings.Contains(b, "Ana &lt;b&gt;") || !strings.Contains(b, "blocat permanent") {
		t.Error(b)
	}
	if v := vhost(); !strings.Contains(v, "context /wp-login.php {") || !strings.Contains(v, "203.0.113.7, 198.51.100.0/24") || strings.Contains(v, "xmlrpc") {
		t.Error(v)
	}
	set("access-delete", url.Values{"ip": {"203.0.113.7/32"}})
	if b := set("access-delete", url.Values{"ip": {"198.51.100.0/24"}}); len(l.srv.Sites.WPAccess(1, "wp.ro").List) != 1 {
		t.Error("the last address was deleted:", b)
	}
	set("access", url.Values{"only": {"0"}})
	if strings.Contains(vhost(), "wp-login") {
		t.Error("everyone")
	}
}

func TestWordPressLogin(t *testing.T) {
	l := newWPEnv(t)
	_, b := l.post("/sites/1/wordpress/login", url.Values{"host": {"wp.ro"}, "user": {"1"}})
	m := regexp.MustCompile(`url=http://wp\.ro/(hpanel-login-[\w-]+\.php)"`).FindStringSubmatch(b)
	if m == nil {
		t.Fatal(b)
	}
	if f := l.read("wp.ro/public_html/wp.ro/" + m[1]); !strings.Contains(f, "unlink(__FILE__)") || !strings.Contains(f, "get_user_by('id', 1)") {
		t.Error(f)
	}
}

// A theme that only WP-CLI can't load is not reported as broken; one that
// stops WordPress is named, with what visitors see.
func TestWordPressTheme(t *testing.T) {
	l := newWPEnv(t)
	l.noCLI = "/home/x/wp-content/themes/tema/f.php"
	body, _ := l.op("refresh", url.Values{})
	if strings.Contains(body, "array_merge") || !strings.Contains(body, "1 de actualizat") {
		t.Error("warned for nothing")
	}
	if _, ran := l.op("plugin-deactivate", url.Values{"item": {"bun"}}); !strings.Contains(ran, "deactivate 'bun' --skip-themes") {
		t.Error(ran)
	}
	if _, ran := l.op("clean", url.Values{"what": {"revisions"}}); !strings.Contains(ran, `/direct.php" 'http`) || strings.Contains(ran, "eval-file") {
		t.Error(ran)
	}
	l.noDirect = true
	body, _ = l.op("refresh", url.Values{})
	if !strings.Contains(body, "se deschide pentru vizitatori") || !strings.Contains(body, "tema Tema: TypeError") || !strings.Contains(body, "fără temă") {
		t.Error("the theme is not named")
	}
	l.down = true
	if body, _ = l.op("refresh", url.Values{}); !strings.Contains(body, "dă eroare și la vizitatori") {
		t.Error("the site is down")
	}
	l.noCLI, l.noDirect, l.down = "", false, false
	l.op("refresh", url.Values{})
	if strings.Contains(l.page("overview"), "array_merge") {
		t.Error("the warning stays")
	}
}
