// Command hpanel is the hosting panel. It runs as the unprivileged "hpanel"
// user; only install/install.sh runs as root.
//
//	hpanel serve              run the web panel
//	hpanel admin <user>       create or reset an admin (password on stdin)
//	hpanel apply              re-render the OLS config and request a reload
//	hpanel reload             request a graceful OLS reload (used by acme.sh)
//	hpanel ols-prepare <httpd_config.conf> <sites user> <include path>
//	                          installer only (root): prepare OLS's main config
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/config"
	"github.com/vadikonline1/shared-hosting/internal/dbm"
	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/web"
)

func main() {
	cfgPath := flag.String("config", "/etc/hpanel/config.json", "config file")
	flag.Parse()
	if flag.Arg(0) == "ols-prepare" {
		// The one subcommand meant for root: a pure text transform of
		// httpd_config.conf, run by the installer. It reads no panel state.
		olsPrepare(flag.Arg(1), flag.Arg(2), flag.Arg(3))
		return
	}
	if os.Geteuid() == 0 {
		log.Fatal("hpanel nu rulează ca root; folosește utilizatorul hpanel")
	}
	// Files the panel creates stay writable for the sites group (PHP).
	syscall.Umask(0o002)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	r := renderer(cfg)

	switch cmd := flag.Arg(0); cmd {
	case "reload":
		must(r.Reload())
	case "apply":
		m, closeFn := manager(cfg, *cfgPath, r)
		defer closeFn()
		must(m.Apply())
	case "admin":
		adminCmd(cfg, flag.Arg(1))
	case "serve", "":
		serve(cfg, *cfgPath, r)
	default:
		log.Fatalf("comandă necunoscută: %s", cmd)
	}
}

func olsPrepare(path, user, include string) {
	if path == "" || user == "" || include == "" {
		log.Fatal("folosire: hpanel ols-prepare <httpd_config.conf> <utilizator site-uri> <cale include>")
	}
	b, err := os.ReadFile(path)
	must(err)
	fi, err := os.Stat(path)
	must(err)
	out := ols.PrepareServerConfig(string(b), user, include)
	tmp := path + ".hpanel-tmp"
	must(os.WriteFile(tmp, []byte(out), fi.Mode().Perm()))
	must(os.Rename(tmp, path))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func renderer(cfg *config.Config) *ols.Renderer {
	return &ols.Renderer{
		ConfDir: cfg.OLS.ConfDir, SitesRoot: cfg.SitesRoot, ChallengeDir: cfg.OLS.ChallengeDir,
		SSLDir: cfg.OLS.SSLDir, PanelHost: cfg.Hostname, PanelUpstream: cfg.OLS.PanelUpstream,
		PHPBinary: cfg.PHP.Binary, DefaultCert: cfg.OLS.DefaultCert, DefaultKey: cfg.OLS.DefaultKey,
		ReloadTrigger: cfg.OLS.ReloadTrigger,
	}
}

func manager(cfg *config.Config, cfgPath string, r *ols.Renderer) (*sites.Manager, func()) {
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	db, err := dbm.Open(cfg.DB.DSN, cfg.DB.UserHost)
	must(err)
	self, err := os.Executable()
	must(err)
	m := &sites.Manager{
		Store: st, OLS: r, DB: db, PHPVersion: cfg.PHP.Version,
		SSL: &ssl.AcmeSh{
			Home: cfg.ACME.Home, Email: cfg.ACME.Email, ChallengeDir: cfg.OLS.ChallengeDir,
			ReloadCmd: self + " -config " + cfgPath + " reload",
		},
		AppsNetwork: cfg.Apps.NetworkMode, PortMin: cfg.Apps.PortMin, PortMax: cfg.Apps.PortMax,
		DefaultIP: cfg.PublicIP, HostSites: cfg.Apps.HostSitesRoot,
	}
	if cfg.Apps.DockerSocket != "" {
		m.Apps = docker.New(cfg.Apps.DockerSocket)
		m.AppsUser = "hpapps"
		if cfg.Apps.NetworkMode != "" {
			m.AppsUser = "" // local dev stack: rootful Docker, no ACLs needed
		}
	}
	return m, func() { st.Close() }
}

func adminCmd(cfg *config.Config, user string) {
	if user == "" {
		log.Fatal("folosire: hpanel admin <utilizator>  (parola se citește de pe stdin)")
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "panel.db"))
	must(err)
	defer st.Close()
	pw, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && pw == "" {
		log.Fatal("lipsește parola pe stdin")
	}
	hash, err := auth.HashPassword(strings.TrimRight(pw, "\r\n"))
	must(err)
	must(st.CreateAdmin(user, hash))
	fmt.Printf("admin %q salvat\n", user)
}

func serve(cfg *config.Config, cfgPath string, r *ols.Renderer) {
	m, closeFn := manager(cfg, cfgPath, r)
	defer closeFn()
	// Make sure the OLS config matches the store on every start.
	if err := m.Apply(); err != nil {
		log.Printf("apply la pornire: %v", err)
	}
	srv := &web.Server{
		Auth: auth.New(m.Store), Sites: m, Store: m.Store,
		PanelHost: cfg.Hostname, PHP: cfg.PHP.Version, Secure: true,
	}
	h, err := srv.Handler()
	must(err)
	hs := &http.Server{
		Addr: cfg.Listen, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
	}
	go func() {
		log.Printf("hpanel ascultă pe %s (panel: https://%s)", cfg.Listen, cfg.Hostname)
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
}
