package sites

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

//go:embed sqlite2mysql.php
var sqlite2mysql string

// importSQLite moves the data of a SQLite file into the database that .env
// names now. It works on a copy: the file stays as it was. The copy first
// gets the migrations of the present code, so that both databases have the
// same tables; the new one gets its column types from the migrations too.
func (j *laravelJob) importSQLite(ctx context.Context, dir, file string) error {
	j.step("Mut datele din " + file + " în MariaDB")
	tmp := fmt.Sprintf("tmp/import-%d", time.Now().UnixNano())
	if err := j.fm.Mkdir(tmp); err != nil {
		return err
	}
	defer func() {
		j.m.openPrivate(j.site) // the copy belongs to the site's user
		if err := j.fm.Remove(tmp); err != nil {
			log.Printf("%s: %s: %v", j.site.Domain, tmp, err)
		}
	}()
	if err := j.fm.Upload(tmp, "copy.php", strings.NewReader(sqlite2mysql)); err != nil {
		return err
	}
	// -wal and -journal hold changes that are not in the file yet.
	err := j.sh(ctx, dir, `t="$HOME/`+tmp+`"; f="$HOME/"`+shellQuote(file)+`
cp "$f" "$t/db.sqlite" || exit 1
for x in wal journal; do if [ -e "$f-$x" ]; then cp "$f-$x" "$t/db.sqlite-$x" || exit 1; fi; done
chmod -R u+rw "$t/"db.sqlite*
rm -f bootstrap/cache/*.php
php "$t/copy.php" check "$t/db.sqlite" || exit 1
DB_CONNECTION=sqlite DB_DATABASE="$t/db.sqlite" DB_URL= DATABASE_URL= php artisan migrate --force --no-ansi`)
	if err != nil {
		return fmt.Errorf("baza %s: %w", file, err)
	}
	if err := j.sh(ctx, dir, "php artisan migrate --force --no-ansi"); err != nil {
		return fmt.Errorf("tabelele din MariaDB: %w", err)
	}
	out := &tailWriter{}
	show := j.out
	j.out = out
	err = j.sh(ctx, dir, `php -d memory_limit=512M "$HOME/`+tmp+`/copy.php" copy "$HOME/`+tmp+`/db.sqlite"`)
	j.out = show
	text, line, ok := strings.Cut(out.String(), "hpanel-import:")
	_, _ = io.WriteString(show, text+"\n")
	if err != nil {
		return fmt.Errorf("mutarea datelor: %w", err)
	}
	var n struct{ Tables, Rows int }
	line, _, _ = strings.Cut(line, "\n")
	if !ok || json.Unmarshal([]byte(line), &n) != nil {
		return errors.New("mutarea datelor nu s-a terminat")
	}
	j.run.Moved = fmt.Sprintf("%d rânduri în %d tabele", n.Rows, n.Tables)
	return nil
}

// pause keeps visitors from changing the old database while it is copied.
func (j *laravelJob) pause(ctx context.Context, dir string, vendor bool) (resume func()) {
	if _, err := j.fm.Stat(dir + "/storage/framework/down"); err == nil || !vendor {
		return func() {}
	}
	if err := j.sh(ctx, dir, "php artisan down --retry=60 --no-ansi"); err != nil {
		log.Printf("laravel %s: mentenanță: %v", j.t.host, err)
	}
	on := true
	return func() {
		if on {
			on = false
			_ = j.sh(context.WithoutCancel(ctx), dir, "rm -f storage/framework/down storage/framework/maintenance.php")
		}
	}
}

// containerKey is the APP_KEY that encrypted the data of a database when the
// project ran in Docker, without one in .env.
func (j *laravelJob) containerKey(db string) string {
	if d, err := j.m.Store.DomainDocker(j.site.ID, j.host); err == nil {
		if k := laravel.ParseEnv(d.Env).Get("APP_KEY"); k != "" {
			return k
		}
	}
	return laravel.KeyBeside(j.fm, db)
}

var (
	composeSchedRe = regexp.MustCompile(`schedule:(work|run)`)
	composeQueueRe = regexp.MustCompile(`queue:(work|listen)`)
)

// containerJobs turns on the cron jobs that had containers of their own.
func (j *laravelJob) containerJobs(dir string) {
	for _, n := range docker.ComposeFiles {
		src, err := j.fm.ReadText(dir + "/" + n)
		if err != nil {
			continue
		}
		for _, x := range []struct {
			re         *regexp.Regexp
			what, name string
		}{{composeSchedRe, "schedule", "sarcinile programate"}, {composeQueueRe, "queue", "coada"}} {
			if !x.re.MatchString(src) {
				continue
			}
			if err := j.m.SetLaravelCron(j.site.ID, j.t.host, x.what, true); err != nil {
				j.warn("%s nu au pornit: %v", x.name, err)
			} else {
				j.warn("am pornit %s ale aplicației, care în Docker aveau containerul lor", x.name)
			}
		}
		return
	}
}

// sqliteProject reports whether a domain that leaves Docker has a Laravel
// project with a SQLite database, and how to set it up with its data in
// MariaDB. One that is served already keeps the database it was given.
func (m *Manager) sqliteProject(x *dockerDomain, d *store.DomainDocker) (o LaravelOpts, ok bool) {
	web := path.Join(d.Dir, laravel.PublicDir)
	if m.LaravelOff(x.site) != "" || !laravel.ValidWebDir(web) {
		return o, false
	}
	now := x.site.WebDir
	if x.id != 0 {
		_, _, h, err := m.host(x.site.ID, x.id)
		if err != nil {
			return o, false
		}
		now = h.WebDir
	}
	if now == web {
		return o, false
	}
	root := m.OLS.SiteRoot(x.site.Domain)
	fm, err := files.Open(root)
	if err != nil {
		return o, false
	}
	defer fm.Close()
	dir := path.Join(x.docRoot, d.Dir)
	p := laravel.At(fm, dir)
	if p == nil || p.DB.Driver != "" && p.DB.Driver != "sqlite" {
		return o, false
	}
	if _, err := fm.Stat(dir + "/" + laravel.PublicDir + "/index.php"); err != nil {
		return o, false
	}
	dbs := laravel.FindSQLite(fm, root, dir)
	if len(dbs) == 0 {
		return o, false
	}
	return LaravelOpts{Sub: d.Dir, NewDB: true, Migrate: true, Import: dbs[0]}, true
}

// dockerData makes what the containers of a domain wrote usable for its PHP.
func (j *laravelJob) dockerData(ctx context.Context, dir string, move bool) error {
	m := j.m
	d, err := m.Store.DomainDocker(j.site.ID, j.host)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	if d.Mode != ModeWebsite {
		if move {
			return fmt.Errorf("%s rulează în Docker, care scrie acum în baza de date: alege întâi „Website” în secțiunea Docker a domeniului", j.t.host)
		}
		return nil
	}
	p := filepath.Join(m.OLS.SiteRoot(j.site.Domain), dir, "storage")
	if fi, err := os.Lstat(p); err != nil || d.Build == "" || !m.theirs(fi) {
		return nil
	}
	x, err := m.dockerDomain(j.site.ID, j.host)
	if err != nil {
		return err
	}
	unlock, err := m.lockDocker(j.site.ID, j.host)
	if err != nil {
		return err
	}
	defer unlock()
	j.step("Preiau datele containerelor")
	if err := m.openDockerData(ctx, x, d); err != nil {
		// It may have been done before: what follows says if it was needed.
		log.Printf("%s: datele containerelor: %v", x.host, err)
		j.warn("nu am putut da site-ului drepturi pe fișierele scrise de containere (%v). Dacă aplicația nu poate scrie, rulează o dată pe server: sudo chmod -R a+rwX %s", firstLine(err), p)
	}
	return nil
}

func firstLine(err error) string {
	s, _, _ := strings.Cut(err.Error(), "\n")
	return s
}

var builtImageRe = regexp.MustCompile(`^[a-z0-9][A-Za-z0-9._/:@-]*$`)

// openDockerData lets the site use the files that its containers, which are
// gone now, left in its directory. They belong to users that only Docker may
// act as, so the project's own image does it. The site's directory keeps
// everyone else out.
func (m *Manager) openDockerData(ctx context.Context, x *dockerDomain, d *store.DomainDocker) error {
	site := m.OLS.SiteRoot(x.site.Domain)
	root, err := filepath.EvalSymlinks(site)
	if err != nil {
		return err
	}
	key := dockerKey(x.site, d.HostID)
	image := key + ":git"
	var dirs []string
	switch d.Build {
	case "compose":
		dir, err := m.projectDir(x, d.Dir)
		if err != nil {
			return err
		}
		_, file := docker.DetectBuild(dir)
		p, err := docker.ParseCompose(dir, file, m.secretsRoot(x.site))
		if err != nil {
			return err
		}
		for _, b := range p.WriteBinds() {
			dirs = append(dirs, filepath.Join(dir, b))
		}
		if len(dirs) == 0 {
			return nil
		}
		if m.Compose == nil {
			return errors.New("docker compose nu e instalat pe server")
		}
		out, err := m.Compose.Run(ctx, dir, key, []string{file, m.overrideFile(x, d)}, "config", "--images", d.RunService)
		if err != nil {
			return err
		}
		image = ""
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); builtImageRe.MatchString(l) {
				image = l
			}
		}
		if image == "" {
			return errors.New("nu găsesc imaginea proiectului")
		}
	case "dockerfile":
		if d.MountPath == "" {
			return nil
		}
		dirs = []string{filepath.Join(root, "data", x.host)}
	default:
		return nil
	}
	if err := m.Services.Ensure(ctx, "apps", 90*time.Second); err != nil {
		return err
	}
	spec := docker.Spec{
		Name: key + "-open", Image: image, User: "0", Entrypoint: []string{"chmod"}, Cmd: []string{"-R", "a+rwX"},
		NetworkMode: "none", DropCaps: true, CapAdd: []string{"FOWNER", "DAC_OVERRIDE"}, MemoryBytes: 256 << 20, PidsLimit: 64,
	}
	for i, p := range dirs {
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if m.HostSites != "" {
			if rel, err := filepath.Rel(root, p); err == nil {
				p = filepath.Join(m.HostSites, x.site.Domain, rel)
			}
		}
		to := fmt.Sprintf("/hpanel/%d", i)
		spec.Binds = append(spec.Binds, p+":"+to)
		spec.Cmd = append(spec.Cmd, to)
	}
	if len(spec.Binds) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if out, err := m.Apps.RunOnce(ctx, spec); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return nil
}
