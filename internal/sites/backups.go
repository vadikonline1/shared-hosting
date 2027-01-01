package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/siteusers"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Settings key: hour of the daily backup run (0-23), or "off".
const SettingBackupHour = "backup_hour"

// DBDumper dumps and imports databases (dbm.Dumper in production).
type DBDumper interface {
	Dump(ctx context.Context, db, path string) error
	Import(ctx context.Context, db string, r io.Reader) error
}

// Backups holds what the backup feature needs; nil disables it.
type Backups struct {
	Runner *backup.Runner
	Dumper DBDumper
	// PGDumper dumps PostgreSQL databases; nil without PostgreSQL.
	PGDumper DBDumper
	TmpDir   string // panel-private staging dir for DB dumps
	Notify   func(subject, body string)

	running sync.Mutex // one backup run at a time
	perSite sync.Map   // domain -> *sync.Mutex: its dumps use one directory
}

// Excluded from site backups: rebuildable or transient data.
var backupExcludes = append([]string{"tmp", "logs", "backup", "restore-*", "node_modules",
	".gunicorn"}, siteusers.KeyDirs...) // a running program's control socket; private keys

// Below this much free space (or 10%) old copies are deleted before a run.
const backupMinFree = 2 << 30

func toTarget(t *store.BackupTarget) (*backup.Target, error) {
	var c backup.Config
	if err := json.Unmarshal([]byte(t.Config), &c); err != nil {
		return nil, err
	}
	return &backup.Target{Kind: t.Kind, Config: c, Password: t.Password,
		KeepDaily: t.KeepDaily, KeepWeekly: t.KeepWeekly, KeepMonthly: t.KeepMonthly,
		Schedule: t.Schedule, KeepLast: t.KeepLast}, nil
}

// AddBackupTarget validates, initialises the restic repository and saves.
// The generated repository password is returned so the admin can store it
// outside the server: without it the backups cannot be read.
func (m *Manager) AddBackupTarget(ctx context.Context, name, kind string, c backup.Config, schedule string, keep int) (string, error) {
	if m.Backups == nil {
		return "", errors.New("backup-ul nu e configurat")
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 {
		return "", errors.New("numele destinației e obligatoriu (max 40 caractere)")
	}
	if schedule == "" {
		schedule = "weekly"
	}
	if keep <= 0 {
		keep = backup.DefaultKeep(schedule)
	}
	pw := auth.RandomToken(24)
	if kind == "site" {
		pw = ""
	}
	t := &backup.Target{Kind: kind, Config: c, Password: pw, Schedule: schedule, KeepLast: keep}
	if err := t.Validate(); err != nil {
		return "", err
	}
	if kind != "site" {
		// restic retries a wrong key or address for 15 minutes; the page waits.
		ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		if err := m.Backups.Runner.Init(ctx, t); err != nil {
			return "", err
		}
	}
	cfg, _ := json.Marshal(t.Config)
	err := m.Store.CreateBackupTarget(&store.BackupTarget{Name: name, Kind: kind, Config: string(cfg), Password: pw,
		Schedule: schedule, KeepLast: keep, Enabled: true})
	return pw, err
}

// BackupSite dumps the site's databases and snapshots its files.
func (m *Manager) BackupSite(ctx context.Context, tgt *store.BackupTarget, site *store.Site) error {
	b := m.Backups
	mu, _ := b.perSite.LoadOrStore(site.Domain, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	runID, err := m.Store.StartBackupRun(tgt.ID, site.Domain)
	if err != nil {
		return err
	}
	snap, unread, err := m.backupSite(ctx, tgt, site)
	msg := "snapshot " + snap
	if err != nil {
		msg = err.Error()
	} else if n := len(unread); n > 0 {
		names := strings.Join(unread[:min(n, 10)], ", ")
		if n > 10 {
			names += fmt.Sprintf(" și încă %d", n-10)
		}
		msg += fmt.Sprintf(". Lipsesc %d fișiere sau directoare pe care panoul nu le poate citi: %s", n, names)
		m.backupNotify("Backup incomplet: "+site.Domain, fmt.Sprintf("Destinație: %s\n\nBackup creat, %s", tgt.Name, msg))
	}
	_ = m.Store.FinishBackupRun(runID, err == nil, msg)
	if err != nil && b.Notify != nil {
		b.Notify("Backup eșuat: "+site.Domain, fmt.Sprintf("Destinație: %s\n\n%s", tgt.Name, msg))
	}
	return err
}

func (m *Manager) backupSite(ctx context.Context, tgt *store.BackupTarget, site *store.Site) (string, []string, error) {
	b := m.Backups
	t, err := toTarget(tgt)
	if err != nil {
		return "", nil, err
	}
	dumpDir := filepath.Join(b.TmpDir, site.Domain, "databases")
	if err := os.RemoveAll(filepath.Dir(dumpDir)); err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(dumpDir, 0o700); err != nil {
		return "", nil, err
	}
	defer os.RemoveAll(filepath.Dir(dumpDir))
	dbs, err := m.Store.Databases(site.ID)
	if err != nil {
		return "", nil, err
	}
	for _, d := range dbs {
		dumper, file := b.Dumper, d.Name+".sql"
		if d.IsPostgres() {
			dumper, file = b.PGDumper, d.Name+".pg.sql"
		}
		if dumper == nil {
			return "", nil, fmt.Errorf("nu pot salva baza %s: lipsește pg_dump", d.Name)
		}
		if err := dumper.Dump(ctx, d.Name, filepath.Join(dumpDir, file)); err != nil {
			return "", nil, err
		}
	}
	m.openPrivate(site)
	resume, err := m.pauseCloud(ctx, site)
	defer resume()
	if err != nil {
		return "", nil, fmt.Errorf("OpenCloud: %w", err)
	}
	if t.Kind == "site" {
		return m.archiveSite(t, site, dumpDir)
	}
	// Re-check the repository each run: a local directory can be wiped or a
	// bucket recreated; init is a no-op when the repository exists.
	if err := b.Runner.Init(ctx, t); err != nil {
		return "", nil, err
	}
	m.freeSpace(ctx, tgt, t, []string{site.Domain})
	paths := []string{m.OLS.SiteRoot(site.Domain), dumpDir}
	excludes := m.backupExcludesFor(site, m.OLS.SiteRoot(site.Domain))
	snap, unread, err := b.Runner.Backup(ctx, t, site.Domain, paths, excludes)
	if err != nil && strings.Contains(err.Error(), "no space left") && m.reclaimAll(ctx, tgt, t) {
		snap, unread, err = b.Runner.Backup(ctx, t, site.Domain, paths, excludes)
	}
	if err != nil {
		return "", nil, err
	}
	if err := b.Runner.Forget(ctx, t, site.Domain); err != nil {
		return snap, unread, fmt.Errorf("snapshot %s creat, dar retenția a eșuat: %w", snap, err)
	}
	return snap, unread, nil
}

// openPrivate lets the panel read what the site's programs made private.
func (m *Manager) openPrivate(site *store.Site) {
	if m.SiteUsers == nil {
		return
	}
	if err := m.SiteUsers.Access(site.Domain, site.Slug); err != nil {
		log.Printf("%s: fișierele private: %v", site.Domain, err)
	}
}

// siteBackupDir is <site>/backup, where "site" targets keep their archives.
func (m *Manager) siteBackupDir(site *store.Site) string {
	return filepath.Join(m.OLS.SiteRoot(site.Domain), "backup")
}

// archiveSite writes <site>/backup/<domain>-<time>.tar.gz (files/ and
// databases/) and keeps the newest KeepLast archives.
func (m *Manager) archiveSite(t *backup.Target, site *store.Site, dumpDir string) (string, []string, error) {
	dir := m.siteBackupDir(site)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		return "", nil, err
	}
	keep := t.KeepLast
	if keep <= 0 {
		keep = 3
	}
	pruned := 0
	// Disk almost full: drop the oldest archives first, down to one.
	for k := keep - 1; k >= 1 && backup.DiskLow(dir, backupMinFree); k-- {
		n, _ := backup.PruneArchives(dir, k)
		pruned += n
	}
	name := backup.ArchiveName(site.Domain, time.Now())
	unread, err := backup.WriteArchive(filepath.Join(dir, name), m.OLS.SiteRoot(site.Domain), m.backupExcludesFor(site, ""), dumpDir)
	if err != nil && strings.Contains(err.Error(), "no space left") {
		n, _ := backup.PruneArchives(dir, 1)
		pruned += n
		unread, err = backup.WriteArchive(filepath.Join(dir, name), m.OLS.SiteRoot(site.Domain), m.backupExcludesFor(site, ""), dumpDir)
	}
	if pruned > 0 {
		m.backupNotify("Backup: spațiu puțin pe disc", fmt.Sprintf("Au fost șterse %d arhive vechi din %s ca să încapă backup-ul nou.", pruned, dir))
	}
	if err != nil {
		return "", nil, err
	}
	if _, err := backup.PruneArchives(dir, keep); err != nil {
		return name, unread, err
	}
	return name, unread, nil
}

func (m *Manager) backupNotify(subject, body string) {
	if m.Backups != nil && m.Backups.Notify != nil {
		m.Backups.Notify(subject, body)
	}
}

// freeSpace: with a local repository on an almost full disk, keep fewer
// copies of the given sites (never fewer than one) until there is room.
func (m *Manager) freeSpace(ctx context.Context, tgt *store.BackupTarget, t *backup.Target, domains []string) {
	if t.Kind != "local" || !backup.DiskLow(t.Config.Path, backupMinFree) {
		return
	}
	keep := t.KeepLast
	if keep <= 0 {
		keep = t.KeepDaily + t.KeepWeekly + t.KeepMonthly
	}
	for k := keep - 1; k >= 1 && backup.DiskLow(t.Config.Path, backupMinFree); k-- {
		for _, d := range domains {
			_ = m.Backups.Runner.ForgetKeep(ctx, t, d, k)
		}
	}
	m.backupNotify("Backup: spațiu puțin pe disc", fmt.Sprintf("Destinația %s (%s) era aproape plină: au fost șterse copiile cele mai vechi.", tgt.Name, t.Config.Path))
}

// reclaimAll keeps only the newest copy of every site; used after a run
// failed for lack of space. Reports whether anything was tried.
func (m *Manager) reclaimAll(ctx context.Context, tgt *store.BackupTarget, t *backup.Target) bool {
	if t.Kind != "local" {
		return false
	}
	all, err := m.Store.Sites()
	if err != nil {
		return false
	}
	for _, s := range all {
		_ = m.Backups.Runner.ForgetKeep(ctx, t, s.Domain, 1)
	}
	m.backupNotify("Backup: disc plin", fmt.Sprintf("Destinația %s s-a umplut: s-a păstrat doar ultima copie a fiecărui site.", tgt.Name))
	return true
}

// RunBackups backs up every site to every enabled target (or one target
// when targetID != 0). Runs never overlap.
func (m *Manager) RunBackups(ctx context.Context, targetID int64) error {
	return m.runBackups(ctx, targetID, time.Time{})
}

// runBackups: with a non-zero day, only the targets whose schedule is due
// that day run.
func (m *Manager) runBackups(ctx context.Context, targetID int64, day time.Time) error {
	if m.Backups == nil {
		return errors.New("backup-ul nu e configurat")
	}
	if !m.Backups.running.TryLock() {
		return errors.New("un backup rulează deja")
	}
	defer m.Backups.running.Unlock()
	targets, err := m.Store.BackupTargets()
	if err != nil {
		return err
	}
	all, err := m.Store.Sites()
	if err != nil {
		return err
	}
	var failed []string
	for i := range targets {
		t := &targets[i]
		if (targetID != 0 && t.ID != targetID) || (targetID == 0 && !t.Enabled) {
			continue
		}
		if !day.IsZero() && !backup.Due(t.Schedule, day.Weekday()) {
			continue
		}
		for j := range all {
			if err := m.BackupSite(ctx, t, &all[j]); err != nil {
				failed = append(failed, t.Name+"/"+all[j].Domain)
			}
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("au eșuat: %s", strings.Join(failed, ", "))
	}
	return nil
}

// BackupScheduler runs RunBackups daily at the configured hour.
func (m *Manager) BackupScheduler(ctx context.Context) {
	for {
		next := time.Now().Truncate(time.Minute).Add(time.Minute)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		h := m.Store.Setting(SettingBackupHour)
		if h == "" {
			h = "3"
		}
		hour, err := strconv.Atoi(h)
		if err != nil || next.Hour() != hour || next.Minute() != 0 {
			continue
		}
		go func() {
			if err := m.runBackups(ctx, 0, next); err != nil {
				log.Printf("backup programat: %v", err)
			}
		}()
	}
}

func (m *Manager) Snapshots(ctx context.Context, targetID int64, site *store.Site) ([]backup.Snapshot, error) {
	tgt, err := m.Store.BackupTarget(targetID)
	if err != nil {
		return nil, err
	}
	t, err := toTarget(tgt)
	if err != nil {
		return nil, err
	}
	if t.Kind == "site" {
		return backup.Archives(m.siteBackupDir(site))
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return m.Backups.Runner.Snapshots(ctx, t, site.Domain)
}

// RestoreSnapshot extracts a snapshot into <site>/restore-<time>/, next to
// the live files; nothing in place is overwritten. Returns that directory,
// relative to the site root.
func (m *Manager) RestoreSnapshot(ctx context.Context, targetID int64, site *store.Site, snapshot string) (string, error) {
	tgt, err := m.Store.BackupTarget(targetID)
	if err != nil {
		return "", err
	}
	t, err := toTarget(tgt)
	if err != nil {
		return "", err
	}
	if t.Kind == "site" && !backup.ValidArchive(snapshot) || t.Kind != "site" && !backup.ValidSnapshot(snapshot) {
		return "", errors.New("snapshot invalid")
	}
	base := "restore-" + time.Now().Format("20060102-150405")
	rel, dir := "", ""
	for i := 1; i < 100; i++ {
		rel = base
		if i > 1 {
			rel = fmt.Sprintf("%s-%d", base, i)
		}
		dir = filepath.Join(m.OLS.SiteRoot(site.Domain), rel)
		if err = os.Mkdir(dir, 0o770); err == nil || !os.IsExist(err) {
			break
		}
	}
	if err != nil {
		return "", err
	}
	if t.Kind == "site" {
		fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
		if err != nil {
			return "", err
		}
		defer fm.Close()
		if IsCloud(site) { // the users' files can be many
			fm.Large = max(1, int64(backup.FreeSpace(dir)/10*9))
		}
		if _, err := fm.Extract("backup/"+snapshot, rel); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
		return rel, nil
	}
	if err := m.Backups.Runner.Restore(ctx, t, snapshot, dir); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return rel, nil
}

// ImportSQL loads an .sql file from the site directory into one of the
// site's databases.
func (m *Manager) ImportSQL(ctx context.Context, site *store.Site, dbID int64, relPath string) error {
	d, err := m.Store.Database(dbID)
	if err != nil || d.SiteID != site.ID {
		return store.ErrNotFound
	}
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return err
	}
	defer fm.Close()
	// Opened through os.Root: the file cannot lie outside the site.
	f, err := fm.Open(relPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.New("alege un fișier .sql din site")
	}
	if d.IsPostgres() {
		if m.Backups.PGDumper == nil {
			return errors.New("lipsește psql")
		}
		return m.Backups.PGDumper.Import(ctx, d.Name, f)
	}
	return m.Backups.Dumper.Import(ctx, d.Name, f)
}
