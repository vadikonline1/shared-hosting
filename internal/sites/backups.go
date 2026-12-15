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
	TmpDir string // panel-private staging dir for DB dumps
	Notify func(subject, body string)

	running sync.Mutex // one backup run at a time
}

// Excluded from site backups: rebuildable or transient data.
var backupExcludes = []string{"tmp", "logs", "restore-*", "node_modules"}

func toTarget(t *store.BackupTarget) (*backup.Target, error) {
	var c backup.Config
	if err := json.Unmarshal([]byte(t.Config), &c); err != nil {
		return nil, err
	}
	return &backup.Target{Kind: t.Kind, Config: c, Password: t.Password,
		KeepDaily: t.KeepDaily, KeepWeekly: t.KeepWeekly, KeepMonthly: t.KeepMonthly}, nil
}

// AddBackupTarget validates, initialises the restic repository and saves.
// The generated repository password is returned so the admin can store it
// outside the server: without it the backups cannot be read.
func (m *Manager) AddBackupTarget(ctx context.Context, name, kind string, c backup.Config, daily, weekly, monthly int) (string, error) {
	if m.Backups == nil {
		return "", errors.New("backup-ul nu e configurat")
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 {
		return "", errors.New("numele destinației e obligatoriu (max 40 caractere)")
	}
	pw := auth.RandomToken(24)
	t := &backup.Target{Kind: kind, Config: c, Password: pw, KeepDaily: daily, KeepWeekly: weekly, KeepMonthly: monthly}
	if err := t.Validate(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := m.Backups.Runner.Init(ctx, t); err != nil {
		return "", err
	}
	cfg, _ := json.Marshal(t.Config)
	err := m.Store.CreateBackupTarget(&store.BackupTarget{Name: name, Kind: kind, Config: string(cfg), Password: pw,
		KeepDaily: daily, KeepWeekly: weekly, KeepMonthly: monthly, Enabled: true})
	return pw, err
}

// BackupSite dumps the site's databases and snapshots its files.
func (m *Manager) BackupSite(ctx context.Context, tgt *store.BackupTarget, site *store.Site) error {
	b := m.Backups
	runID, err := m.Store.StartBackupRun(tgt.ID, site.Domain)
	if err != nil {
		return err
	}
	snap, err := m.backupSite(ctx, tgt, site)
	msg := "snapshot " + snap
	if err != nil {
		msg = err.Error()
	}
	_ = m.Store.FinishBackupRun(runID, err == nil, msg)
	if err != nil && b.Notify != nil {
		b.Notify("Backup eșuat: "+site.Domain, fmt.Sprintf("Destinație: %s\n\n%s", tgt.Name, msg))
	}
	return err
}

func (m *Manager) backupSite(ctx context.Context, tgt *store.BackupTarget, site *store.Site) (string, error) {
	b := m.Backups
	t, err := toTarget(tgt)
	if err != nil {
		return "", err
	}
	// Re-check the repository each run: a local directory can be wiped or a
	// bucket recreated; init is a no-op when the repository exists.
	if err := b.Runner.Init(ctx, t); err != nil {
		return "", err
	}
	dumpDir := filepath.Join(b.TmpDir, site.Domain, "databases")
	if err := os.RemoveAll(filepath.Dir(dumpDir)); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dumpDir, 0o700); err != nil {
		return "", err
	}
	defer os.RemoveAll(filepath.Dir(dumpDir))
	dbs, err := m.Store.Databases(site.ID)
	if err != nil {
		return "", err
	}
	for _, d := range dbs {
		if err := b.Dumper.Dump(ctx, d.Name, filepath.Join(dumpDir, d.Name+".sql")); err != nil {
			return "", err
		}
	}
	snap, err := b.Runner.Backup(ctx, t, site.Domain, []string{m.OLS.SiteRoot(site.Domain), dumpDir}, backupExcludes)
	if err != nil {
		return "", err
	}
	if err := b.Runner.Forget(ctx, t, site.Domain); err != nil {
		return snap, fmt.Errorf("snapshot %s creat, dar retenția a eșuat: %w", snap, err)
	}
	return snap, nil
}

// RunBackups backs up every site to every enabled target (or one target
// when targetID != 0). Runs never overlap.
func (m *Manager) RunBackups(ctx context.Context, targetID int64) error {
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
			if err := m.RunBackups(ctx, 0); err != nil {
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
	if !backup.ValidSnapshot(snapshot) {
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
	return m.Backups.Dumper.Import(ctx, d.Name, f)
}
