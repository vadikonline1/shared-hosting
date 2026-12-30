package sites

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cms"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/pagecache"
)

// installWordPress runs in the background after a CMS site is created and
// records the outcome on the site (cms_status) and in a notification.
func (m *Manager) installWordPress(siteID int64, admin cms.Admin) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	err := m.doInstallWordPress(ctx, siteID, admin)
	status := "ok"
	if err != nil {
		status = err.Error()
		log.Printf("wordpress site %d: %v", siteID, err)
	}
	_ = m.Store.SetSiteCMS(siteID, "wordpress", status)
	if err == nil && m.PageCacheReady() && m.Store.Setting(SettingPageCacheWP) != "off" {
		if err := m.SetPageCache(siteID, pagecache.Config{On: true, TTL: pagecache.DefaultTTLWordPress}); err != nil {
			log.Printf("wordpress site %d: cache de pagini: %v", siteID, err)
		}
	}
	site, _ := m.Store.Site(siteID)
	if site == nil || m.Notify == nil {
		return
	}
	if err != nil {
		m.Notify("WordPress: instalarea a eșuat pe "+site.Domain, status)
	} else {
		m.Notify("WordPress instalat: "+site.Domain, fmt.Sprintf("Administrare: https://%s/wp-admin/ (utilizator %s).", site.Domain, admin.User))
	}
}

func (m *Manager) doInstallWordPress(ctx context.Context, siteID int64, admin cms.Admin) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	tarball, err := m.WordPress.Fetch(ctx)
	if err != nil {
		return err
	}
	root := m.OLS.SiteRoot(site.Domain)
	fm, err := files.Open(root)
	if err != nil {
		return err
	}
	defer fm.Close()

	// Unpack into tmp/, then move wordpress/* into the served directory.
	stage := fmt.Sprintf("tmp/wp-install-%d", time.Now().UnixNano())
	defer os.RemoveAll(filepath.Join(root, stage))
	if err := fm.Mkdir(stage); err != nil {
		return err
	}
	src, err := os.Open(tarball)
	if err != nil {
		return err
	}
	staged, err := fm.Stage("wordpress.tar.gz", src)
	src.Close()
	if err != nil {
		return err
	}
	defer fm.Remove(staged)
	if _, err := fm.Extract(staged, stage); err != nil {
		return fmt.Errorf("dezarhivarea WordPress: %w", err)
	}
	from := stage + "/wordpress"
	if _, err := fm.Stat(from + "/wp-settings.php"); err != nil {
		return fmt.Errorf("arhiva WordPress nu conține wordpress/wp-settings.php")
	}
	pub := site.DocRoot()
	_ = fm.Remove(pub + "/index.html")
	ents, err := fm.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := fm.Rename(from+"/"+e.Name(), pub+"/"+e.Name()); err != nil {
			return fmt.Errorf("mutarea %s: %w", e.Name(), err)
		}
	}

	db, pass, err := m.CreateDatabase(ctx, site.ID, "wp")
	if err != nil {
		return fmt.Errorf("baza de date: %w", err)
	}
	if err := m.Store.SetDatabaseHost(db.ID, site.Domain); err != nil {
		return err
	}
	host := m.PHPDBHost
	if host == "" {
		host = "localhost"
	}
	cfg, err := fm.OpenFile(pub+"/wp-config.php", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	_, err = io.WriteString(cfg, cms.Config(site.Domain, db.Name, db.User, pass, host))
	if cerr := cfg.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	// PHP runs as the sites user, in the sites group: WordPress must be
	// able to write its files for updates, plugins and uploads.
	_ = filepath.WalkDir(filepath.Join(root, pub), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return os.Chmod(p, 0o775|os.ModeSetgid)
		}
		if filepath.Base(p) == "wp-config.php" {
			return os.Chmod(p, 0o640)
		}
		return os.Chmod(p, 0o664)
	})
	return m.WordPress.Install(ctx, site.Domain, admin, 3*time.Minute)
}
