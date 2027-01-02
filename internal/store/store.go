// Package store is the panel's own state, kept in SQLite inside the panel
// user's private data directory.
package store

import (
	"database/sql"
	"errors"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("nu există")

type Store struct{ db *sql.DB }

type Site struct {
	ID         int64
	Domain     string
	Slug       string
	Kind       string // "php" or "static"
	PHPVersion string
	// DisableFunctions is PHP's disable_functions for the site ("" = none).
	DisableFunctions string
	// PHPExt is what the site changed from the default extensions
	// ("+apcu,-redis"), PHPIni its own php.ini lines (internal/phpext).
	PHPExt, PHPIni string
	// PageCache is the page cache's settings (internal/pagecache, JSON).
	PageCache string
	// Bots is which robots the site refuses (internal/bots); "" = as the
	// server.
	Bots string
	// WAF is the site's web filter mode (package waf; "" = as the server),
	// WAFSkip its exceptions.
	WAF, WAFSkip string
	// Wildcard: the site also answers on *.<domain>, with a wildcard
	// certificate (DNS-01 through Cloudflare).
	Wildcard bool
	// Suspended: the site serves only the "temporarily suspended" page.
	Suspended bool
	// RestartGen changes on every restart (new lsphp process).
	RestartGen int
	// DomainOff: only the site's own domain is stopped, its other hosts are
	// not. DomainGen is RestartGen for that domain alone.
	DomainOff bool
	DomainGen int
	// SPFInclude: extra "include:" domains for the SPF record, space separated.
	SPFInclude string
	// CMS: platform of the site's own domain ("wordpress", "laravel"), and
	// the result of its installation ("installing", "ok" or the error).
	CMS       string
	CMSStatus string
	// AppSource: "git" for Docker sites built from their repository
	// (compose file or Dockerfile); "" = a ready image. BuildKind and
	// WebService record how the last deploy ran ("compose" + service).
	AppSource  string
	BuildKind  string
	WebService string
	PanelAlias bool // serve the panel at panel.<domain> and admin.<domain>
	SSL        bool
	CreatedAt  time.Time
	// SecretsManual: secrets found in public_html are not moved to
	// private_html automatically.
	SecretsManual bool
	// DomainDir: the domain is served from public_html/<domain> (see DocRoot).
	DomainDir bool
	// WebDir is the part of DocRoot that the web server serves: "public" for
	// a Laravel project ("" = all of it).
	WebDir string

	// Apps (kind "node", "docker", "python", "rust") and reverse proxies (kind
	// "proxy"). Python and Rust settings are in SitePython.
	Upstream      string // proxy: host:port to forward to
	Image         string // node/docker: container image
	Cmd           string // node/docker: command (empty = image default)
	ContainerPort int    // port the app listens on inside the container
	HostPort      int    // port published on 127.0.0.1
	Env           string // KEY=VALUE lines
	MountPath     string // docker: where the site's data/ dir is mounted

	// Cloudflare
	CFZone    string
	CFProxied bool
}

// IsApp reports whether the site is served by a container.
func (s *Site) IsApp() bool { return s.Kind == "node" || s.Kind == "docker" }

// IsPython reports whether the site is a Python application run natively
// (package pyapp).
func (s *Site) IsPython() bool { return s.Kind == "python" }

// IsRust reports whether the site is a Rust program run natively.
func (s *Site) IsRust() bool { return s.Kind == "rust" }

// IsNative reports whether package pyapp runs the site.
func (s *Site) IsNative() bool { return s.IsPython() || s.IsRust() }

// IsProxied reports whether OLS forwards the site to an upstream.
func (s *Site) IsProxied() bool { return s.IsApp() || s.IsNative() || s.Kind == "proxy" }

type Database struct {
	ID     int64
	SiteID int64
	Name   string
	User   string
	Engine string // "mariadb" or "postgres"
	Host   string // the site's domain or subdomain that uses it ("" = not recorded)
}

// IsPostgres reports whether the database lives in PostgreSQL.
func (d Database) IsPostgres() bool { return d.Engine == "postgres" }

const schema = `
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY,
  domain TEXT NOT NULL UNIQUE,
  slug TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  php_version TEXT NOT NULL,
  panel_alias INTEGER NOT NULL DEFAULT 1,
  ssl INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cron_jobs (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  schedule TEXT NOT NULL,
  command TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sftp_users (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL DEFAULT '',
  authorized_keys TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS site_git (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  mode TEXT NOT NULL,
  branch TEXT NOT NULL DEFAULT '',
  token TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL,
  keep TEXT NOT NULL DEFAULT '',
  interval_min INTEGER NOT NULL DEFAULT 0,
  hook_secret TEXT NOT NULL,
  last_ref TEXT NOT NULL DEFAULT '',
  last_sha TEXT NOT NULL DEFAULT '',
  last_at INTEGER NOT NULL DEFAULT 0,
  last_status TEXT NOT NULL DEFAULT '',
  checked_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS site_hook (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  secret TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS site_python (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  version TEXT NOT NULL,
  mode TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  workers INTEGER NOT NULL,
  post_install TEXT NOT NULL DEFAULT '',
  static_dir TEXT NOT NULL DEFAULT '',
  media_dir TEXT NOT NULL DEFAULT '',
  stopped INTEGER NOT NULL DEFAULT 0,
  setup INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS site_secrets (
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  path TEXT NOT NULL,                     -- relative to public_html
  reason TEXT NOT NULL,
  at INTEGER NOT NULL,
  public INTEGER NOT NULL DEFAULT 0,      -- put back by the user: leave it there
  PRIMARY KEY (site_id, path)
);
CREATE TABLE IF NOT EXISTS site_hosts (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  host TEXT NOT NULL UNIQUE,
  ssl INTEGER NOT NULL DEFAULT 0,
  cf_zone TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS site_docker (
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  host_id INTEGER NOT NULL,               -- site_hosts.id, 0 = the site's own domain
  mode TEXT NOT NULL,
  path TEXT NOT NULL,
  dir TEXT NOT NULL,
  service TEXT NOT NULL,
  port INTEGER NOT NULL,
  env TEXT NOT NULL,
  mount_path TEXT NOT NULL,
  host_port INTEGER NOT NULL,
  live INTEGER NOT NULL,
  build TEXT NOT NULL,
  run_service TEXT NOT NULL,
  run_port INTEGER NOT NULL,
  private TEXT NOT NULL,
  status TEXT NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (site_id, host_id)
);
CREATE TABLE IF NOT EXISTS site_redirects (
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  host_id INTEGER NOT NULL,               -- site_hosts.id, 0 = the site's own domain
  target TEXT NOT NULL,
  code INTEGER NOT NULL,
  keep_path INTEGER NOT NULL,
  PRIMARY KEY (site_id, host_id)
);
CREATE TABLE IF NOT EXISTS site_dns (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  serial INTEGER NOT NULL DEFAULT 0,
  hash TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS dns_records (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  content TEXT NOT NULL,
  ttl INTEGER NOT NULL,
  priority INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS dns_links (
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  zone TEXT NOT NULL,
  cf_id TEXT NOT NULL,
  here TEXT NOT NULL,
  there TEXT NOT NULL,
  modified INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (site_id, key)
);
CREATE TABLE IF NOT EXISTS dns_released (
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  PRIMARY KEY (site_id, key)
);
CREATE TABLE IF NOT EXISTS site_keys (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  engine TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  made INTEGER NOT NULL DEFAULT 0,
  checked_at INTEGER NOT NULL DEFAULT 0,
  problem TEXT NOT NULL DEFAULT '',
  UNIQUE(site_id, engine, kind, name, value)
);
CREATE TABLE IF NOT EXISTS backup_targets (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  config TEXT NOT NULL,
  password TEXT NOT NULL,
  keep_daily INTEGER NOT NULL DEFAULT 7,
  keep_weekly INTEGER NOT NULL DEFAULT 4,
  keep_monthly INTEGER NOT NULL DEFAULT 6,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS backup_runs (
  id INTEGER PRIMARY KEY,
  target_id INTEGER NOT NULL REFERENCES backup_targets(id) ON DELETE CASCADE,
  site TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  finished_at INTEGER NOT NULL DEFAULT 0,
  ok INTEGER NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS mail_domains (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mailboxes (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  local TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  quota_mb INTEGER NOT NULL DEFAULT 0,
  UNIQUE(site_id, local)
);
CREATE TABLE IF NOT EXISTS mail_aliases (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  local TEXT NOT NULL,
  dest TEXT NOT NULL,
  UNIQUE(site_id, local)
);
CREATE TABLE IF NOT EXISTS user_sites (
  user_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, site_id)
);
CREATE TABLE IF NOT EXISTS user_channels (
  user_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,                   -- email, telegram, slack, discord
  config TEXT NOT NULL DEFAULT '',      -- connected destination (JSON)
  enabled INTEGER NOT NULL DEFAULT 1,
  pending TEXT NOT NULL DEFAULT '',     -- waits for the code of its test message
  code TEXT NOT NULL DEFAULT '',        -- hash
  code_exp INTEGER NOT NULL DEFAULT 0,
  tries INTEGER NOT NULL DEFAULT 0,
  last_ok INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (user_id, kind)
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  username TEXT NOT NULL,
  ip TEXT NOT NULL,
  action TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS databases (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  name TEXT NOT NULL UNIQUE,
  user TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS firewall_rules (
  id INTEGER PRIMARY KEY,
  port INTEGER NOT NULL,
  proto TEXT NOT NULL,
  source TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE(port, proto, source)
);
CREATE TABLE IF NOT EXISTS login_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_failures (
  ip TEXT NOT NULL,
  service TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_failures_ip ON auth_failures(ip, at);
CREATE TABLE IF NOT EXISTS site_outmail (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  per_hour INTEGER NOT NULL DEFAULT -1,  -- -1 = server default, 0 = no limit
  per_day INTEGER NOT NULL DEFAULT -1,
  max_rcpt INTEGER NOT NULL DEFAULT -1,
  trans_day INTEGER NOT NULL DEFAULT -1,
  trans_senders TEXT NOT NULL DEFAULT '',
  gen INTEGER NOT NULL DEFAULT 0          -- new rate counters after a release
);
CREATE TABLE IF NOT EXISTS mail_quarantine (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  scan TEXT NOT NULL DEFAULT '',
  was_suspended INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  released_at INTEGER NOT NULL DEFAULT 0,
  released_by TEXT NOT NULL DEFAULT '',
  release_note TEXT NOT NULL DEFAULT ''
);
-- Journal of the mail sent from this server, read from Exim's log.
CREATE TABLE IF NOT EXISTS out_messages (
  id INTEGER PRIMARY KEY,
  exim_id TEXT NOT NULL UNIQUE,
  at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  site_id INTEGER REFERENCES sites(id) ON DELETE CASCADE,
  source TEXT NOT NULL DEFAULT '',      -- site | mailbox | local ('' = not known yet)
  sender_key TEXT NOT NULL DEFAULT '',  -- site:<id> | box:<address> | local:<user or domain>
  sender TEXT NOT NULL DEFAULT '',      -- envelope sender
  hfrom TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  script TEXT NOT NULL DEFAULT '',
  cwd TEXT NOT NULL DEFAULT '',
  score REAL,                           -- rspamd (NULL = not scanned)
  trans INTEGER NOT NULL DEFAULT 0,
  hold TEXT NOT NULL DEFAULT '',        -- why it was held (X-HPanel-Hold)
  nrcpt INTEGER NOT NULL DEFAULT 0,
  nsent INTEGER NOT NULL DEFAULT 0,
  nfailed INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'queued' -- queued sent partial failed deferred held deleted limit
);
CREATE INDEX IF NOT EXISTS out_messages_at ON out_messages(at);
CREATE INDEX IF NOT EXISTS out_messages_sender ON out_messages(sender_key, at);
CREATE INDEX IF NOT EXISTS out_messages_site ON out_messages(site_id, at);
CREATE INDEX IF NOT EXISTS out_messages_updated ON out_messages(updated_at);
CREATE TABLE IF NOT EXISTS out_rcpts (
  msg_id INTEGER NOT NULL REFERENCES out_messages(id) ON DELETE CASCADE,
  addr TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued', -- queued sent failed deferred deleted
  detail TEXT NOT NULL DEFAULT '',      -- answer of the receiving server
  at INTEGER NOT NULL,
  PRIMARY KEY (msg_id, addr)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mail_alerts (
  id INTEGER PRIMARY KEY,
  sender_key TEXT NOT NULL,
  site_id INTEGER REFERENCES sites(id) ON DELETE CASCADE,
  level TEXT NOT NULL,                  -- suspect | spam
  points INTEGER NOT NULL,
  reasons TEXT NOT NULL,                -- one per line
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  closed_at INTEGER NOT NULL DEFAULT 0,
  closed_by TEXT NOT NULL DEFAULT ''    -- '' = closed by itself
);
CREATE INDEX IF NOT EXISTS mail_alerts_key ON mail_alerts(sender_key, closed_at);
CREATE TABLE IF NOT EXISTS malware_scans (
  scan_id TEXT PRIMARY KEY,
  seen_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS malware_hits (
  id INTEGER PRIMARY KEY,
  scan_id TEXT NOT NULL,
  site_id INTEGER NOT NULL DEFAULT 0,   -- 0 = not inside a site
  file TEXT NOT NULL,
  signature TEXT NOT NULL,
  quarantine_path TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,                 -- quarantined, found, restored, deleted
  found_at INTEGER NOT NULL,
  handled_by TEXT NOT NULL DEFAULT '',
  handled_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ip_bans (
  ip TEXT PRIMARY KEY,
  until INTEGER NOT NULL,      -- unix time; 0 = permanent
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_allow (
  cidr TEXT PRIMARY KEY,
  note TEXT NOT NULL DEFAULT '',
  auto INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ip_offenders (
  ip TEXT PRIMARY KEY,
  level INTEGER NOT NULL,
  last_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS shield_events (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  ip TEXT NOT NULL,
  rule TEXT NOT NULL,
  action TEXT NOT NULL,
  until INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS shield_events_at ON shield_events(at);
CREATE TABLE IF NOT EXISTS site_health (
  host TEXT PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  off INTEGER NOT NULL DEFAULT 0,       -- not checked
  path TEXT NOT NULL DEFAULT '/',
  state TEXT NOT NULL DEFAULT '',
  since INTEGER NOT NULL DEFAULT 0,     -- in this state
  checked_at INTEGER NOT NULL DEFAULT 0,
  fails INTEGER NOT NULL DEFAULT 0,     -- failed checks in a row
  alerted INTEGER NOT NULL DEFAULT 0,   -- the admin was told it is down
  was_up INTEGER NOT NULL DEFAULT 0,    -- visitors could load it once
  result TEXT NOT NULL DEFAULT ''       -- JSON of health.Result
);
CREATE TABLE IF NOT EXISTS vuln_scans (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  at INTEGER NOT NULL,
  report TEXT NOT NULL,                 -- JSON of vulnscan.Report
  notified TEXT NOT NULL DEFAULT '',    -- vulnerabilities already reported, one per line
  notified_at INTEGER NOT NULL DEFAULT 0
);
-- Robots recognised by name in the web log, per day.
CREATE TABLE IF NOT EXISTS bot_hits (
  day INTEGER NOT NULL,                 -- unix time of the day's start (UTC)
  site TEXT NOT NULL,                   -- slug
  kind TEXT NOT NULL,
  bot TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0,
  refused INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, site, bot)
);
-- What the web filter found: totals per day, and the last requests.
CREATE TABLE IF NOT EXISTS waf_days (
  day INTEGER NOT NULL,                 -- unix time of the day's start (UTC)
  site TEXT NOT NULL,                   -- slug
  kind TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, site, kind)
);
CREATE TABLE IF NOT EXISTS waf_events (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  site TEXT NOT NULL,
  ip TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,                   -- without the parameters
  kind TEXT NOT NULL,
  rules TEXT NOT NULL,                  -- JSON of []waf.Rule
  blocked INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS waf_events_site ON waf_events(site, id);
-- Sites paused because anyone could take them over.
CREATE TABLE IF NOT EXISTS vuln_blocks (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  was_suspended INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  released_at INTEGER NOT NULL DEFAULT 0,
  released_by TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS vuln_accepted (
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  component TEXT NOT NULL,              -- vulnscan.Component.Key
  vuln TEXT NOT NULL,
  by TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  at INTEGER NOT NULL,
  PRIMARY KEY (site_id, component, vuln)
);
CREATE TABLE IF NOT EXISTS cert_notices (
  key TEXT PRIMARY KEY,
  not_after INTEGER NOT NULL DEFAULT 0,
  level INTEGER NOT NULL DEFAULT -1,    -- days left at the last notification
  muted INTEGER NOT NULL DEFAULT 0
);
-- Attacks on sites, from their start to their end.
CREATE TABLE IF NOT EXISTS site_attacks (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  started_at INTEGER NOT NULL,
  last_at INTEGER NOT NULL,
  ended_at INTEGER NOT NULL DEFAULT 0,  -- 0 = going on
  big INTEGER NOT NULL DEFAULT 0,
  notified INTEGER NOT NULL DEFAULT 0,
  hits INTEGER NOT NULL DEFAULT 0,
  ips INTEGER NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0,
  peak INTEGER NOT NULL DEFAULT 0,      -- requests per minute
  peak_ips INTEGER NOT NULL DEFAULT 0,
  info TEXT NOT NULL DEFAULT ''         -- JSON of attackInfo
);
CREATE INDEX IF NOT EXISTS site_attacks_site ON site_attacks(site_id);
CREATE INDEX IF NOT EXISTS site_attacks_open ON site_attacks(ended_at);
CREATE TABLE IF NOT EXISTS health_events (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  host TEXT NOT NULL,
  at INTEGER NOT NULL,
  up INTEGER NOT NULL,
  message TEXT NOT NULL
);`

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// migrate adds columns introduced after the first release.
func migrate(db *sql.DB) error {
	if err := addColumns(db, "sites", map[string]string{
		"upstream":          "TEXT NOT NULL DEFAULT ''",
		"image":             "TEXT NOT NULL DEFAULT ''",
		"cmd":               "TEXT NOT NULL DEFAULT ''",
		"container_port":    "INTEGER NOT NULL DEFAULT 0",
		"host_port":         "INTEGER NOT NULL DEFAULT 0",
		"env":               "TEXT NOT NULL DEFAULT ''",
		"mount_path":        "TEXT NOT NULL DEFAULT ''",
		"cf_zone":           "TEXT NOT NULL DEFAULT ''",
		"cf_proxied":        "INTEGER NOT NULL DEFAULT 0",
		"disable_functions": "TEXT NOT NULL DEFAULT ''",
		"php_ext":           "TEXT NOT NULL DEFAULT ''",
		"php_ini":           "TEXT NOT NULL DEFAULT ''",
		"page_cache":        "TEXT NOT NULL DEFAULT ''",
		"wildcard":          "INTEGER NOT NULL DEFAULT 0",
		"suspended":         "INTEGER NOT NULL DEFAULT 0",
		"restart_gen":       "INTEGER NOT NULL DEFAULT 0",
		"spf_include":       "TEXT NOT NULL DEFAULT ''",
		"cms":               "TEXT NOT NULL DEFAULT ''",
		"cms_status":        "TEXT NOT NULL DEFAULT ''",
		"app_source":        "TEXT NOT NULL DEFAULT ''",
		"build_kind":        "TEXT NOT NULL DEFAULT ''",
		"web_service":       "TEXT NOT NULL DEFAULT ''",
		"secrets_manual":    "INTEGER NOT NULL DEFAULT 0",
		"bots":              "TEXT NOT NULL DEFAULT ''",
		"waf":               "TEXT NOT NULL DEFAULT ''",
		"waf_skip":          "TEXT NOT NULL DEFAULT ''",
		"domain_dir":        "INTEGER NOT NULL DEFAULT 0",
		"domain_off":        "INTEGER NOT NULL DEFAULT 0",
		"domain_gen":        "INTEGER NOT NULL DEFAULT 0",
		"web_dir":           "TEXT NOT NULL DEFAULT ''",
	}); err != nil {
		return err
	}
	if err := addColumns(db, "vuln_blocks", map[string]string{
		"open_until": "INTEGER NOT NULL DEFAULT 0", // open to people until then; 0 = never was
		"gate_key":   "TEXT NOT NULL DEFAULT ''",   // package gate; '' = stopped
	}); err != nil {
		return err
	}
	if err := addColumns(db, "site_git", map[string]string{"variant": "TEXT NOT NULL DEFAULT ''"}); err != nil {
		return err
	}
	if err := addColumns(db, "site_hosts", map[string]string{
		"stopped":     "INTEGER NOT NULL DEFAULT 0",
		"web_dir":     "TEXT NOT NULL DEFAULT ''",
		"restart_gen": "INTEGER NOT NULL DEFAULT 0",
	}); err != nil {
		return err
	}
	if err := addColumns(db, "sftp_users", map[string]string{"expires_at": "INTEGER NOT NULL DEFAULT 0"}); err != nil {
		return err
	}
	if err := addColumns(db, "firewall_rules", map[string]string{"expires_at": "INTEGER NOT NULL DEFAULT 0"}); err != nil {
		return err
	}
	if err := addColumns(db, "dns_records", map[string]string{
		"proxied":    "INTEGER NOT NULL DEFAULT 0",
		"updated_at": "INTEGER NOT NULL DEFAULT 0",
	}); err != nil {
		return err
	}
	if err := addColumns(db, "databases", map[string]string{
		"engine": "TEXT NOT NULL DEFAULT 'mariadb'",
		"host":   "TEXT NOT NULL DEFAULT ''",
	}); err != nil {
		return err
	}
	hadFW, err := hasColumn(db, "ip_bans", "fw")
	if err != nil {
		return err
	}
	if err := addColumns(db, "mailboxes", map[string]string{
		"send_only": "INTEGER NOT NULL DEFAULT 0",
		"forward":   "TEXT NOT NULL DEFAULT ''",
		"keep_copy": "INTEGER NOT NULL DEFAULT 1",
		"cc":        "TEXT NOT NULL DEFAULT ''",
		"bcc":       "TEXT NOT NULL DEFAULT ''",
	}); err != nil {
		return err
	}
	if err := addColumns(db, "ip_bans", map[string]string{
		"fw":      "INTEGER NOT NULL DEFAULT 0",
		"rule":    "TEXT NOT NULL DEFAULT 'login'",
		"level":   "INTEGER NOT NULL DEFAULT 0",
		"proxied": "INTEGER NOT NULL DEFAULT 0",
	}); err != nil {
		return err
	}
	if !hadFW {
		// Permanent bans were always dropped by the firewall.
		if _, err := db.Exec(`UPDATE ip_bans SET fw=1 WHERE until=0`); err != nil {
			return err
		}
	}
	// Older targets ran every day: they stay "daily" with their old policy.
	if err := addColumns(db, "backup_targets", map[string]string{
		"schedule":  "TEXT NOT NULL DEFAULT 'daily'",
		"keep_last": "INTEGER NOT NULL DEFAULT 0",
	}); err != nil {
		return err
	}
	if err := addColumns(db, "admins", map[string]string{
		"role":         "TEXT NOT NULL DEFAULT 'admin'",
		"totp_secret":  "TEXT NOT NULL DEFAULT ''",
		"totp_pending": "TEXT NOT NULL DEFAULT ''",
		"totp_last":    "INTEGER NOT NULL DEFAULT 0",
		"recovery":     "TEXT NOT NULL DEFAULT ''",
		"email":        "TEXT NOT NULL DEFAULT ''",
	}); err != nil {
		return err
	}
	return migrateAccess(db)
}

func hasColumn(db *sql.DB, table, col string) (bool, error) {
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, table, col).Scan(&n)
	return n > 0, err
}

func addColumns(db *sql.DB, table string, cols map[string]string) error {
	have := map[string]bool{}
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	for name, def := range cols {
		if !have[name] {
			if _, err := db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + name + ` ` + def); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- settings ---

func (s *Store) Setting(key string) string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// DropSettings deletes a setting and those whose key continues it after a ":".
func (s *Store) DropSettings(key string) error {
	_, err := s.db.Exec(`DELETE FROM settings WHERE key=? OR substr(key, 1, ?)=?`, key, len(key)+1, key+":")
	return err
}

func (s *Store) Close() error { return s.db.Close() }

// --- admins & sessions ---

// CreateAdmin creates an admin or, for an existing user, resets the
// password, makes it an admin and turns 2FA off (the CLI recovery path).
func (s *Store) CreateAdmin(username, hash string) error {
	_, err := s.db.Exec(`INSERT INTO admins(username, password_hash, role) VALUES(?, ?, 'admin')
		ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, role='admin',
		totp_secret='', totp_pending='', recovery=''`, username, hash)
	if err == nil {
		_, err = s.db.Exec(`DELETE FROM sessions WHERE admin_id=(SELECT id FROM admins WHERE username=?)`, username)
	}
	return err
}

func (s *Store) CreateSession(tokenHash string, adminID int64, csrf string, exp time.Time) error {
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash, admin_id, csrf, expires_at) VALUES(?,?,?,?)`,
		tokenHash, adminID, csrf, exp.Unix())
	return err
}

func (s *Store) Session(tokenHash string) (adminID int64, csrf string, err error) {
	var exp int64
	err = s.db.QueryRow(`SELECT admin_id, csrf, expires_at FROM sessions WHERE token_hash=?`, tokenHash).Scan(&adminID, &csrf, &exp)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && time.Now().Unix() > exp) {
		return 0, "", ErrNotFound
	}
	return
}

func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash=? OR expires_at < ?`, tokenHash, time.Now().Unix())
	return err
}

// --- sites ---

const siteCols = `id, domain, slug, kind, php_version, panel_alias, ssl, created_at, upstream, image, cmd, container_port, host_port, env, mount_path, cf_zone, cf_proxied, disable_functions, wildcard, suspended, restart_gen, spf_include, cms, cms_status, app_source, build_kind, web_service, secrets_manual, domain_dir, php_ext, php_ini, page_cache, bots, waf, waf_skip, domain_off, domain_gen, web_dir`

type scanner interface{ Scan(...any) error }

func scanSite(r scanner) (*Site, error) {
	var st Site
	var created int64
	err := r.Scan(&st.ID, &st.Domain, &st.Slug, &st.Kind, &st.PHPVersion, &st.PanelAlias, &st.SSL, &created,
		&st.Upstream, &st.Image, &st.Cmd, &st.ContainerPort, &st.HostPort, &st.Env, &st.MountPath, &st.CFZone, &st.CFProxied, &st.DisableFunctions, &st.Wildcard, &st.Suspended, &st.RestartGen, &st.SPFInclude, &st.CMS, &st.CMSStatus, &st.AppSource, &st.BuildKind, &st.WebService, &st.SecretsManual, &st.DomainDir, &st.PHPExt, &st.PHPIni, &st.PageCache, &st.Bots, &st.WAF, &st.WAFSkip, &st.DomainOff, &st.DomainGen, &st.WebDir)
	if err != nil {
		return nil, err
	}
	st.CreatedAt = time.Unix(created, 0)
	return &st, nil
}

func (s *Store) CreateSite(site *Site) error {
	res, err := s.db.Exec(`INSERT INTO sites(domain, slug, kind, php_version, panel_alias, ssl, created_at,
		upstream, image, cmd, container_port, host_port, env, mount_path, cf_zone, cf_proxied, app_source, web_service, domain_dir) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		site.Domain, site.Slug, site.Kind, site.PHPVersion, site.PanelAlias, site.SSL, time.Now().Unix(),
		site.Upstream, site.Image, site.Cmd, site.ContainerPort, site.HostPort, site.Env, site.MountPath, site.CFZone, site.CFProxied, site.AppSource, site.WebService, site.DomainDir)
	if err != nil {
		return err
	}
	site.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) Sites() ([]Site, error) {
	rows, err := s.db.Query(`SELECT ` + siteCols + ` FROM sites ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		st, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *st)
	}
	return out, rows.Err()
}

func (s *Store) Site(id int64) (*Site, error) {
	st, err := scanSite(s.db.QueryRow(`SELECT `+siteCols+` FROM sites WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return st, err
}

func (s *Store) SiteBySlug(slug string) (*Site, error) {
	st, err := scanSite(s.db.QueryRow(`SELECT `+siteCols+` FROM sites WHERE slug=?`, slug))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return st, err
}

func (s *Store) SlugTaken(slug string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM sites WHERE slug=?`, slug).Scan(&n)
	return n > 0, err
}

// SetSitePHP changes a PHP site's version and disable_functions.
func (s *Store) SetSitePHP(id int64, version, disable string) error {
	_, err := s.db.Exec(`UPDATE sites SET php_version=?, disable_functions=? WHERE id=?`, version, disable, id)
	return err
}

// SetSitePHPExt saves a site's changes from the default extensions.
func (s *Store) SetSitePHPExt(id int64, delta string) error {
	_, err := s.db.Exec(`UPDATE sites SET php_ext=? WHERE id=?`, delta, id)
	return err
}

// SetSitePHPIni saves a site's own php.ini lines.
func (s *Store) SetSitePHPIni(id int64, ini string) error {
	_, err := s.db.Exec(`UPDATE sites SET php_ini=? WHERE id=?`, ini, id)
	return err
}

// SetSitePageCache saves a site's page cache settings.
func (s *Store) SetSitePageCache(id int64, cfg string) error {
	_, err := s.db.Exec(`UPDATE sites SET page_cache=? WHERE id=?`, cfg, id)
	return err
}

func (s *Store) SetSiteSuspended(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE sites SET suspended=? WHERE id=?`, on, id)
	return err
}

func (s *Store) SetSiteBuild(id int64, source, kind, service, image string, port int) error {
	_, err := s.db.Exec(`UPDATE sites SET app_source=?, build_kind=?, web_service=?, image=?, container_port=? WHERE id=?`, source, kind, service, image, port, id)
	return err
}

func (s *Store) SetSiteCMS(id int64, cms, status string) error {
	_, err := s.db.Exec(`UPDATE sites SET cms=?, cms_status=? WHERE id=?`, cms, status, id)
	return err
}

func (s *Store) SetSiteSPF(id int64, include string) error {
	_, err := s.db.Exec(`UPDATE sites SET spf_include=? WHERE id=?`, include, id)
	return err
}

func (s *Store) BumpSiteRestart(id int64) error {
	_, err := s.db.Exec(`UPDATE sites SET restart_gen=restart_gen+1 WHERE id=?`, id)
	return err
}

func (s *Store) SetSiteWildcard(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE sites SET wildcard=? WHERE id=?`, on, id)
	return err
}

func (s *Store) SetSiteSSL(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE sites SET ssl=? WHERE id=?`, on, id)
	return err
}

// UpdateApp saves the editable app/proxy and Cloudflare fields.
func (s *Store) UpdateApp(st *Site) error {
	_, err := s.db.Exec(`UPDATE sites SET upstream=?, image=?, cmd=?, container_port=?, host_port=?, env=?, mount_path=?,
		cf_zone=?, cf_proxied=? WHERE id=?`,
		st.Upstream, st.Image, st.Cmd, st.ContainerPort, st.HostPort, st.Env, st.MountPath, st.CFZone, st.CFProxied, st.ID)
	return err
}

// SetSiteKind turns a site into another kind, with the fields of its
// application; the rest of the site stays.
func (s *Store) SetSiteKind(st *Site) error {
	_, err := s.db.Exec(`UPDATE sites SET kind=?, php_version=?, upstream=?, image=?, cmd=?, container_port=?, host_port=?, env=?,
		mount_path=?, app_source=?, web_service=?, build_kind='' WHERE id=?`,
		st.Kind, st.PHPVersion, st.Upstream, st.Image, st.Cmd, st.ContainerPort, st.HostPort, st.Env,
		st.MountPath, st.AppSource, st.WebService, st.ID)
	return err
}

// SetSiteZone records the Cloudflare zone of a site and its proxy choice.
func (s *Store) SetSiteZone(id int64, zone string, proxied bool) error {
	_, err := s.db.Exec(`UPDATE sites SET cf_zone=?, cf_proxied=? WHERE id=?`, zone, proxied, id)
	return err
}

// UsedHostPorts lists ports already given to apps.
func (s *Store) UsedHostPorts() (map[int]bool, error) {
	rows, err := s.db.Query(`SELECT host_port FROM sites WHERE host_port > 0 UNION SELECT host_port FROM site_docker WHERE host_port > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := map[int]bool{}
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		used[p] = true
	}
	return used, rows.Err()
}

func (s *Store) DeleteSite(id int64) error {
	for _, t := range []string{"bot_hits", "waf_days", "waf_events"} {
		if _, err := s.db.Exec(`DELETE FROM `+t+` WHERE site=(SELECT slug FROM sites WHERE id=?)`, id); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`DELETE FROM sites WHERE id=?`, id)
	return err
}

// --- databases ---

func (s *Store) CreateDatabase(d *Database) error {
	res, err := s.db.Exec(`INSERT INTO databases(site_id, name, user, engine, host) VALUES(?,?,?,?,?)`, d.SiteID, d.Name, d.User, d.engine(), d.Host)
	if err != nil {
		return err
	}
	d.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) Databases(siteID int64) ([]Database, error) {
	rows, err := s.db.Query(`SELECT id, site_id, name, user, engine, host FROM databases WHERE site_id=? ORDER BY name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Database
	for rows.Next() {
		var d Database
		if err := rows.Scan(&d.ID, &d.SiteID, &d.Name, &d.User, &d.Engine, &d.Host); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) Database(id int64) (*Database, error) {
	var d Database
	err := s.db.QueryRow(`SELECT id, site_id, name, user, engine, host FROM databases WHERE id=?`, id).Scan(&d.ID, &d.SiteID, &d.Name, &d.User, &d.Engine, &d.Host)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (d *Database) engine() string {
	if d.Engine == "" {
		return "mariadb"
	}
	return d.Engine
}

// SetDatabaseHost records which domain or subdomain of the site uses a
// database: its full name, or "" for none in particular.
func (s *Store) SetDatabaseHost(id int64, host string) error {
	_, err := s.db.Exec(`UPDATE databases SET host=? WHERE id=?`, host, id)
	return err
}

func (s *Store) DeleteDatabase(id int64) error {
	_, err := s.db.Exec(`DELETE FROM databases WHERE id=?`, id)
	return err
}
