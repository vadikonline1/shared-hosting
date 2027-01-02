package sites

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/gitsync"
	"github.com/vadikonline1/shared-hosting/internal/laravel"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// GitIntervals are the automatic check intervals offered (minutes).
var GitIntervals = []struct {
	Min  int
	Name string
}{{0, "doar manual / webhook"}, {15, "la 15 minute"}, {60, "la o oră"}, {1440, "zilnic"}}

var keepRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// GitKeepBackups is how many pre-deploy backups stay in backup/git/.
const GitKeepBackups = 5

var gitLocks sync.Map // site id -> *sync.Mutex

// PythonGitKeep is what a deploy leaves in place in a Python site's app/
// unless the user changes it.
const PythonGitKeep = ".env media staticfiles db.sqlite3"

// RustGitKeep is the same for a Rust site.
const RustGitKeep = ".env media data"

// GitTargets are the directories a site kind can deploy into.
func (m *Manager) GitTargets(site *store.Site) []string {
	if site.IsApp() || site.IsNative() {
		return []string{"app"}
	}
	return m.DocRoots(site)
}

// inPublic reports whether a target lies in public_html, and its path there.
func inPublic(target string) (rel string, ok bool) {
	rel, ok = strings.CutPrefix(target+"/", files.PublicDir+"/")
	return rel, ok
}

// GitOpts is what the Git form sets.
type GitOpts struct {
	URL, Mode, Branch, Variant, Token, Target, Keep string
	Interval                                        int
	KeepToken                                       bool // empty token field: keep the saved one
}

// SaveGit validates and stores a site's Git settings.
func (m *Manager) SaveGit(siteID int64, o GitOpts) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if m.Git == nil {
		return errors.New("git nu e instalat pe server")
	}
	old, _ := m.Store.SiteGit(siteID)
	if o.KeepToken && old != nil && o.Token == "" {
		o.Token = old.Token
	}
	r := gitsync.Repo{URL: o.URL, Mode: o.Mode, Branch: o.Branch, Variant: o.Variant, Token: strings.TrimSpace(o.Token)}
	if err := r.Validate(); err != nil {
		return err
	}
	okTarget := false
	for _, t := range m.GitTargets(site) {
		okTarget = okTarget || t == o.Target
	}
	if !okTarget {
		return errors.New("director țintă invalid")
	}
	var keep []string
	for _, k := range strings.Fields(strings.ReplaceAll(o.Keep, ",", " ")) {
		if !keepRe.MatchString(k) || k == "." || k == ".." {
			return fmt.Errorf("nume de păstrat invalid: %q (doar nume din primul nivel, ex. .env uploads)", k)
		}
		keep = append(keep, k)
	}
	okInt := false
	for _, i := range GitIntervals {
		okInt = okInt || i.Min == o.Interval
	}
	if !okInt {
		return errors.New("interval invalid")
	}
	secret, err := m.GitHookSecret(siteID)
	if err != nil {
		return err
	}
	g := &store.SiteGit{SiteID: siteID, URL: r.URL, Mode: r.Mode, Branch: r.Branch, Variant: r.Variant, Token: r.Token,
		Target: o.Target, Keep: strings.Join(keep, " "), Interval: o.Interval, HookSecret: secret}
	return m.Store.SaveSiteGit(g)
}

// GitHookSecret is the site's webhook token. It exists before the Git
// settings are saved, so the panel can always show the final address.
func (m *Manager) GitHookSecret(siteID int64) (string, error) {
	if g, err := m.Store.SiteGit(siteID); err == nil {
		return g.HookSecret, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	return m.Store.SiteHook(siteID, auth.RandomToken(24))
}

// GitHookOK checks a webhook secret in constant time. Without saved Git
// settings there is nothing to deploy, so no secret is accepted.
func (m *Manager) GitHookOK(siteID int64, secret string) bool {
	g, err := m.Store.SiteGit(siteID)
	return err == nil && secret != "" && subtle.ConstantTimeCompare([]byte(g.HookSecret), []byte(secret)) == 1
}

// DeployGit fetches the configured ref and replaces the target directory
// with it, after archiving the current files to backup/git/. Kept names
// (e.g. .env, uploads) are left in place. One deploy per site at a time.
func (m *Manager) DeployGit(ctx context.Context, siteID int64) (string, error) {
	mu, _ := gitLocks.LoadOrStore(siteID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return "", errors.New("un deploy rulează deja pentru acest site")
	}
	defer mu.(*sync.Mutex).Unlock()
	g, err := m.Store.SiteGit(siteID)
	if err != nil {
		return "", errors.New("Git nu e configurat pentru acest site")
	}
	ref, sha, err := m.deployGit(ctx, g)
	status := "ok"
	if err != nil {
		status = err.Error()
		ref, sha = g.LastRef, g.LastSHA
	}
	_ = m.Store.SetGitResult(siteID, ref, sha, status)
	if site, e := m.Store.Site(siteID); e == nil && err == nil {
		go m.purgeLogged(site)
	}
	if err != nil && m.Notify != nil {
		if site, e := m.Store.Site(siteID); e == nil {
			m.Notify("Deploy Git eșuat: "+site.Domain, status)
		}
	}
	return sha, err
}

func (m *Manager) deployGit(ctx context.Context, g *store.SiteGit) (string, string, error) {
	site, err := m.Store.Site(g.SiteID)
	if err != nil {
		return "", "", err
	}
	repo := gitRepo(g)
	found, err := m.Git.Find(ctx, repo)
	if err != nil {
		return "", "", err
	}
	work := filepath.Join(m.GitWork, site.Slug)
	tarPath := filepath.Join(m.GitWork, site.Slug+".tar")
	defer os.Remove(tarPath)
	ref, sha, stagedName := found.Label(), found.ID, "git.tar"
	if found.Asset != nil {
		stagedName = found.Asset.Name
		err = m.Git.Download(ctx, repo, found.Asset, tarPath)
	} else {
		sha, err = m.Git.Archive(ctx, repo, found.Ref, work, tarPath)
	}
	if err != nil {
		return "", "", err
	}

	root := m.OLS.SiteRoot(site.Domain)
	fm, err := files.Open(root)
	if err != nil {
		return "", "", err
	}
	defer fm.Close()
	src, err := os.Open(tarPath)
	if err != nil {
		return "", "", err
	}
	staged, err := fm.Stage(stagedName, src)
	src.Close()
	if err != nil {
		return "", "", err
	}
	defer fm.Remove(staged)
	stage := fmt.Sprintf("tmp/git-%d", time.Now().UnixNano())
	defer os.RemoveAll(filepath.Join(root, stage))
	if err := fm.Mkdir(stage); err != nil {
		return "", "", err
	}
	if _, err := fm.Extract(staged, stage); err != nil {
		return "", "", fmt.Errorf("despachetare: %w", err)
	}
	if found.Asset != nil {
		if stage, err = unwrap(fm, stage); err != nil {
			return "", "", err
		}
	}

	// Backup of the current files.
	target := filepath.Join(root, g.Target)
	bdir := filepath.Join(root, "backup", "git")
	if err := os.MkdirAll(bdir, 0o770); err != nil {
		return "", "", err
	}
	m.openPrivate(site)
	// What the containers write stays in place, so it needs no copy.
	kept, err := m.dockerKept(site, fm, g.Target, stage)
	if err != nil {
		return "", "", err
	}
	unread, err := backup.WriteArchive(filepath.Join(bdir, backup.ArchiveName(site.Domain, time.Now())), target, topLevel(kept), "")
	unread = slices.DeleteFunc(unread, func(p string) bool {
		rel, err := filepath.Rel(target, p)
		return err == nil && slices.ContainsFunc(kept, func(k string) bool { return inside(filepath.ToSlash(rel), k) })
	})
	if err == nil && len(unread) > 0 {
		// The deploy replaces them: nothing may be lost.
		err = fmt.Errorf("fișier care nu poate fi citit: %s", unread[0])
	}
	if err != nil {
		return "", "", fmt.Errorf("backup înainte de deploy: %w", err)
	}
	_, _ = backup.PruneArchives(bdir, GitKeepBackups)

	keep := map[string]bool{}
	for _, k := range strings.Fields(g.Keep) {
		keep[k] = true
	}
	lj := m.laravelTarget(site, g.Target, laravel.PublicDir)
	var plain *laravelJob // a Laravel project that is not configured yet
	if lj == nil && laravel.At(fm, stage) != nil && m.dockerTarget(site, g.Target) == nil {
		plain = m.laravelTarget(site, g.Target, "")
	}
	ready := false
	if plain != nil && laravel.At(fm, g.Target) != nil {
		lj = plain // the same things stay
	}
	if lj != nil || plain != nil {
		_, err := fm.Stat(stage + "/vendor/autoload.php")
		ready = err == nil // it brings its packages
	}
	if lj != nil {
		for _, k := range laravelGitKeep {
			keep[k] = true
		}
		if ready {
			delete(keep, "vendor")
		}
		back, err := lj.keepSQLite(fm, g.Target, stage)
		defer back()
		if err != nil {
			return "", "", fmt.Errorf("baza SQLite: %w", err)
		}
	}
	if g.Target == files.PublicDir {
		// Directories of the site's other domains, not of this code.
		hosts, err := m.Store.SiteHosts(site.ID)
		if err != nil {
			return "", "", err
		}
		for _, h := range hosts {
			keep[h.Host] = true
		}
	}
	pub, public := inPublic(g.Target)
	err = replaceTree(fm, stage, g.Target, "", kept, keep, func(p string) bool {
		// The link of a secret moved to private_html stays too: the
		// repository rarely has that file, and the site needs it.
		return public && fm.MovedLink(pub+p)
	})
	if err != nil {
		return "", "", err
	}
	if public {
		m.SweepSecretsLogged(site.ID) // the repository may hold a .env
	}
	if plain != nil {
		if !ready {
			if err := plain.unpacked(ctx, fm); err != nil {
				return "", "", fmt.Errorf("fișierele sunt aduse, dar pachetele PHP (vendor) nu s-au putut instala: %w. Dacă release-ul are o arhivă pregătită pentru hosting, alege-o la „Ce se ia din release”", err)
			}
		}
	} else if lj != nil {
		if err := lj.deployed(ctx, fm); err != nil {
			return "", "", fmt.Errorf("fișierele sunt aduse, dar pregătirea Laravel a eșuat: %w", err)
		}
	}
	// New code: a new build for Docker sites from Git, fresh PHP processes
	// (opcache) or a restarted container otherwise.
	if site.Kind == "docker" && site.AppSource == "git" {
		if err := m.Deploy(ctx, site.ID); err != nil {
			return "", "", fmt.Errorf("fișierele sunt aduse, dar build-ul a eșuat: %w", err)
		}
	} else if d := m.dockerTarget(site, g.Target); d != nil {
		if err := m.DockerAction(ctx, site.ID, d.HostID, "deploy"); err != nil {
			return "", "", fmt.Errorf("fișierele sunt aduse, dar Docker nu a pornit: %w", err)
		}
		if d.Mode == ModeBoth && site.Kind == "php" {
			if err := m.Store.BumpHostRestart(site.ID, d.HostID); err != nil {
				return "", "", err
			}
			if err := m.Apply(); err != nil {
				return "", "", err
			}
		}
	} else if site.IsNative() {
		// New requirements (a new build) too, then a restart.
		if err := m.Store.BumpPythonSetup(site.ID); err != nil {
			return "", "", err
		}
		if err := m.Apply(); err != nil {
			return "", "", err
		}
	} else if site.Kind == "php" || site.IsApp() {
		if err := m.Restart(ctx, site.ID); err != nil {
			log.Printf("git %s: repornire: %v", site.Domain, err)
		}
	}
	return ref, sha, nil
}

func gitRepo(g *store.SiteGit) *gitsync.Repo {
	return &gitsync.Repo{URL: g.URL, Mode: g.Mode, Branch: g.Branch, Variant: g.Variant, Token: g.Token}
}

// GitVariants lists what the newest release of a repository offers. The saved
// token is used only for the saved address.
func (m *Manager) GitVariants(ctx context.Context, siteID int64, addr, token string) ([]gitsync.Variant, error) {
	if m.Git == nil {
		return nil, errors.New("git nu e instalat pe server")
	}
	r := &gitsync.Repo{URL: addr, Mode: "release", Token: strings.TrimSpace(token)}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if old, err := m.Store.SiteGit(siteID); err == nil && r.Token == "" && old.URL == r.URL {
		r.Token = old.Token
	}
	return m.Git.Variants(ctx, r)
}

// unwrap goes into the single directory a release archive often has around
// its files (app-1.2.0/...), and refuses an empty archive.
func unwrap(fm *files.FM, dir string) (string, error) {
	list, err := fm.List(dir)
	if err != nil {
		return "", err
	}
	list = slices.DeleteFunc(list, func(e files.Entry) bool { return e.Name == "__MACOSX" })
	if len(list) == 0 {
		return "", errors.New("arhiva din release e goală")
	}
	if len(list) == 1 && list[0].IsDir {
		return dir + "/" + list[0].Name, nil
	}
	return dir, nil
}

// topLevel are the paths without a directory in them, except .env: the backup
// before a deploy has it.
func topLevel(paths []string) []string {
	return slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return strings.Contains(p, "/") || p == ".env" })
}

// GitLoop checks the sites with an interval and deploys when the remote
// commit changed.
func (m *Manager) GitLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.gitCheck(ctx, time.Now())
	}
}

func (m *Manager) gitCheck(ctx context.Context, now time.Time) {
	list, err := m.Store.SiteGits()
	if err != nil {
		return
	}
	for _, g := range list {
		if g.Interval == 0 || now.Sub(g.CheckedAt) < time.Duration(g.Interval)*time.Minute {
			continue
		}
		_ = m.Store.SetGitChecked(g.SiteID, now)
		found, err := m.Git.Find(ctx, gitRepo(&g))
		if err != nil {
			log.Printf("git site %d: %v", g.SiteID, err)
			continue
		}
		if found.ID != g.LastSHA {
			if _, err := m.DeployGit(ctx, g.SiteID); err != nil {
				log.Printf("git site %d: %v", g.SiteID, err)
			}
		}
	}
}
