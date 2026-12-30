// Package config loads the panel configuration written by the installer.
//
// The file lives at /etc/hpanel/config.json, owned root:hpanel with mode 0640:
// the panel user can read it but cannot change it.
package config

import (
	"encoding/json"
	"fmt"
	"os"
)

type Config struct {
	// Listen is the loopback address the panel binds to. OpenLiteSpeed
	// terminates TLS on :443 and proxies to it.
	Listen string `json:"listen"`
	// Hostname is the main panel hostname, e.g. panel.example.com.
	Hostname string `json:"hostname"`
	// PublicIP is the address DNS records point to (detected at install,
	// editable in Settings).
	PublicIP string `json:"public_ip"`
	// DataDir holds the SQLite database and runtime files (0700, panel user).
	DataDir string `json:"data_dir"`
	// SitesRoot is the parent of every site directory, e.g. /home/hpsites.
	SitesRoot string `json:"sites_root"`
	// SitesGroup is the Unix group OLS workers and PHP run as.
	SitesGroup string `json:"sites_group"`

	OLS  OLSConfig  `json:"ols"`
	PHP  PHPConfig  `json:"php"`
	DB   DBConfig   `json:"mariadb"`
	ACME ACMEConfig `json:"acme"`
	SMTP SMTPConfig `json:"smtp"`
	Apps AppsConfig `json:"apps"`
	SFTP SFTPConfig `json:"sftp"`
	Cron CronConfig `json:"cron"`
	Mail MailConfig `json:"mail"`
	// Webmail is SnappyMail, run by OLS as its own user. Empty Root = off.
	Webmail WebmailConfig `json:"webmail"`
	// PHPMyAdmin and PGAdmin: web tools for the site databases, reached
	// only through the panel (/dbadmin/). Empty = off.
	PHPMyAdmin PHPMyAdminConfig `json:"phpmyadmin"`
	PGAdmin    struct {
		// Socket of hpanel-pgadmin.socket; only the panel can open it.
		Socket string `json:"socket"`
		// FullSockets of the temporary instances (hpanel-pgadmin-full@N).
		FullSockets []string `json:"full_sockets"`
	} `json:"pgadmin"`
	// Antivirus: ClamAV's clamd (host:port or unix socket). Empty = off.
	Antivirus struct {
		Clamd string `json:"clamd"`
	} `json:"antivirus"`
	// Postgres: the panel's PostgreSQL account (URL DSN). Empty = off.
	Postgres struct {
		DSN string `json:"dsn"`
	} `json:"postgres"`
	// DNS: the directory where the panel writes the local zones (BIND);
	// empty when BIND isn't installed.
	DNS struct {
		Dir string `json:"dir"`
	} `json:"dns"`
	// Shield: attack detection. WebLog is the web log of all sites, written
	// by OLS where only the panel can read it; EximLog Exim's main log.
	// Empty = that source is not followed.
	Shield struct {
		WebLog  string `json:"web_log"`
		EximLog string `json:"exim_log"`
	} `json:"shield"`
	// SiteUsers: every site has its own Linux user (hp_<slug>) and lives in
	// SitesRoot/<domain> (SitesRoot = /home); root creates them through
	// hpanel-siteusers.path.
	SiteUsers bool `json:"site_users"`
	// Python sites, run by hpanel-python.service (root daemon that starts
	// each application as its site's user). They need SiteUsers.
	Python struct {
		Enabled bool `json:"enabled"`
	} `json:"python"`
	// Rust sites, run by the same service.
	Rust struct {
		Enabled bool `json:"enabled"`
	} `json:"rust"`
	// CMS: where WordPress is downloaded from (default wordpress.org).
	CMS struct {
		WordPressURL string `json:"wordpress_url"`
	} `json:"cms"`
}

// PHPMyAdminConfig describes the phpMyAdmin install made by install.sh.
type PHPMyAdminConfig struct {
	Root string `json:"root"` // OLS vhRoot; the code is Root/phpmyadmin
	Data string `json:"data"` // sessions and temporary files (0700, User)
	User string `json:"user"` // Unix user its PHP runs as
	// Listen is the loopback address OLS serves it on. The port is below
	// 1024, so no site can take it while OLS restarts and read the
	// passwords the panel sends there.
	Listen string `json:"listen"`
	// Secret is sent with every request; phpMyAdmin refuses the others.
	Secret string `json:"secret"`
}

// WebmailConfig describes the SnappyMail install made by install.sh.
type WebmailConfig struct {
	// Root is the OLS vhRoot; SnappyMail is Root/snappymail (the
	// document root). Root-owned, world-readable code.
	Root string `json:"root"`
	// Data holds SnappyMail's settings, user files, cache and temp (0700, User).
	Data string `json:"data"`
	// User is the Unix user SnappyMail's PHP runs as (not the sites user).
	User string `json:"user"`
}

// MailConfig is for the Exim + Dovecot mail server. Empty Dir = not installed.
type MailConfig struct {
	// Dir holds the lookup files, passwd file, DKIM keys and TLS copy
	// (owner hpanel, group hpmail), e.g. /var/lib/hpanel-mail.
	Dir string `json:"dir"`
	// VmailDir is the mail store, owned by vmail (group-writable for the
	// panel so that deleted mailboxes can be removed).
	VmailDir string `json:"vmail_dir"`
	// ReloadTrigger is watched by hpanel-mail-reload.path (root): reloads
	// Dovecot and Exim after a certificate change.
	ReloadTrigger string `json:"reload_trigger"`
	DKIMSelector  string `json:"dkim_selector"`
}

type SFTPConfig struct {
	// Listen is where the built-in SFTP server accepts connections, e.g.
	// ":2222". Empty disables it.
	Listen string `json:"listen"`
}

type CronConfig struct {
	// JobsFile is written by the panel and read by the cron daemon, which
	// runs as the sites user (hpanel-cron.service).
	JobsFile string `json:"jobs_file"`
	// PathExtra is prepended to PATH for jobs (the lsphp bin dir, so that
	// "php artisan schedule:run" uses the server's PHP).
	PathExtra string `json:"path_extra"`
}

// AppsConfig is for Node.js / Docker sites, run by a rootless Docker daemon
// that belongs to the unprivileged hpapps user.
type AppsConfig struct {
	// DockerSocket is the rootless daemon's socket; empty disables apps.
	DockerSocket string `json:"docker_socket"`
	// NetworkMode, when set (e.g. "container:hpanel-dev-panel-1"), makes app
	// containers share that network namespace instead of publishing a port
	// on 127.0.0.1. Used by the local development stack.
	NetworkMode string `json:"network_mode"`
	// HostSitesRoot is SitesRoot as the Docker daemon sees it, when the two
	// differ (local dev stack: the panel runs in a container). Empty = same.
	HostSitesRoot string `json:"host_sites_root"`
	PortMin       int    `json:"port_min"`
	PortMax       int    `json:"port_max"`
}

type OLSConfig struct {
	// ConfDir is the panel-owned directory included from httpd_config.conf.
	ConfDir string `json:"conf_dir"`
	// ReloadTrigger is a file watched by a root systemd path unit; writing to
	// it makes systemd run a graceful OLS restart. No sudo involved.
	ReloadTrigger string `json:"reload_trigger"`
	// ChallengeDir is served at /.well-known/acme-challenge/ on every vhost.
	ChallengeDir string `json:"challenge_dir"`
	// SSLDir holds issued certificates.
	SSLDir string `json:"ssl_dir"`
	// PageCacheDir holds the pages OLS keeps for the PHP sites (root's; OLS
	// makes a directory in it for each site). Empty = no page cache.
	PageCacheDir string `json:"page_cache_dir"`
	// PanelUpstream is the panel address OLS proxies to.
	PanelUpstream string `json:"panel_upstream"`
	// DefaultCert/DefaultKey is the self-signed fallback certificate.
	DefaultCert string `json:"default_cert"`
	DefaultKey  string `json:"default_key"`
	// SuspendedDir holds the page of suspended sites (readable by the OLS
	// workers). Empty: <challenge_dir>/../../../suspended.
	SuspendedDir string `json:"suspended_dir"`
}

type PHPConfig struct {
	// Version is the version root installed, e.g. "8.5". It is the default
	// for every new site.
	Version string `json:"version"`
	// Binary is the lsphp binary, e.g. /usr/local/lsws/lsphp85/bin/lsphp.
	Binary string `json:"binary"`
	// IniDir holds the extensions and php.ini values of each site; ""
	// leaves every site with the server's PHP configuration.
	IniDir string `json:"ini_dir"`
}

type DBConfig struct {
	DSN string `json:"dsn"` // e.g. hpanel:secret@unix(/run/mysqld/mysqld.sock)/
	// UserHost is the host part of the MariaDB accounts made for sites:
	// "localhost" on a normal server, "%" when MariaDB runs in another
	// container (local development).
	UserHost string `json:"user_host"`
}

type ACMEConfig struct {
	Home  string `json:"home"`  // acme.sh install dir, owned by the panel user
	Email string `json:"email"` // account e-mail
}

type SMTPConfig struct {
	Addr string `json:"addr"` // local Exim, 127.0.0.1:25
	From string `json:"from"`
	To   string `json:"to"` // admin notifications
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8090"
	}
	if c.Apps.PortMin == 0 {
		c.Apps.PortMin, c.Apps.PortMax = 20000, 29999
	}
	if c.DB.UserHost == "" {
		c.DB.UserHost = "localhost"
	}
	if c.OLS.PanelUpstream == "" {
		c.OLS.PanelUpstream = c.Listen
	}
	if c.DataDir == "" || c.SitesRoot == "" || c.OLS.ConfDir == "" {
		return nil, fmt.Errorf("config: data_dir, sites_root and ols.conf_dir are required")
	}
	return &c, nil
}
