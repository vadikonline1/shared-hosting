// Package shield detects attacks on the whole server and blocks the
// addresses they come from.
//
// It has two halves. The panel (unprivileged) reads the logs, counts
// offences per address (Engine) and writes who must be blocked to a file.
// A small root daemon (Kernel, "hpanel shield-daemon") turns that file into
// its own nftables table, inet hpanel_shield, which drops the traffic before
// any service sees it. Port scans and connection floods are caught by the
// kernel itself, without any log.
//
// Bans climb a ladder (30 minutes, 4 hours, 24 hours, permanent). Addresses
// on the allow list are never blocked.
package shield

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/bots"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Modes of the whole system.
const (
	ModeBlock   = "block"   // detect and block
	ModeMonitor = "monitor" // detect and record only
	ModeOff     = "off"
)

// RuleDef is one kind of offence, with its default limits.
type RuleDef struct {
	Key, Name, Desc string
	Max             int // offences ...
	Window          int // ... within this many seconds
	On              bool
	// Kernel rules are counted by nftables: Max is a rate.
	Kernel bool
	Unit   string // what Max counts
}

// Rules is the catalogue, in the order the panel shows it.
var Rules = []RuleDef{
	{Key: "port_scan", Name: "Scanare de porturi", Desc: "conexiuni la porturi închise și pachete TCP malformate (nmap, masscan)", Max: 10, Window: 60, On: true, Kernel: true, Unit: "porturi pe minut"},
	{Key: "conn_flood", Name: "Flood de conexiuni", Desc: "prea multe conexiuni noi pe 80/443; oprit direct în kernel", Max: 60, Window: 1, On: true, Kernel: true, Unit: "conexiuni pe secundă"},
	{Key: "ssh", Name: "SSH: parole ghicite", Desc: "autentificări eșuate și utilizatori inexistenți", Max: 5, Window: 600, On: true, Unit: "încercări"},
	{Key: "mail_auth", Name: "E-mail: parole ghicite", Desc: "IMAP, POP3 și SMTP", Max: 8, Window: 600, On: true, Unit: "încercări"},
	{Key: "smtp_abuse", Name: "SMTP: abuz", Desc: "încercări de relay, adrese inexistente, erori de protocol", Max: 10, Window: 600, On: true, Unit: "respingeri"},
	{Key: "web_login", Name: "Login pe site-uri", Desc: "wp-login.php și webmail: parole greșite", Max: 10, Window: 600, On: true, Unit: "încercări"},
	{Key: "web_xmlrpc", Name: "WordPress xmlrpc.php", Desc: "cereri POST repetate (ghicire de parole, pingback)", Max: 30, Window: 600, On: true, Unit: "cereri"},
	{Key: "web_attack", Name: "Atacuri web", Desc: "SQL injection, path traversal, execuție de cod, Log4Shell, folosire ca proxy", Max: 2, Window: 600, On: true, Unit: "cereri"},
	{Key: "web_waf", Name: "Cereri oprite de filtrul web", Desc: "formulare, date JSON și cookie-uri cu SQL injection, XSS sau alt atac, recunoscute de filtrul web", Max: 8, Window: 600, On: true, Unit: "cereri"},
	{Key: "web_probe", Name: "Căutare de fișiere sensibile", Desc: ".env, .git, copii de bază de date, phpMyAdmin, webshell-uri, exploit-uri cunoscute", Max: 3, Window: 600, On: true, Unit: "cereri"},
	{Key: "web_scan", Name: "Scanare de site", Desc: "multe adrese diferite care nu există (404/403)", Max: 40, Window: 300, On: true, Unit: "adrese diferite"},
	{Key: "web_tool", Name: "Unelte de atac", Desc: "sqlmap, nikto, nuclei, wpscan, zgrab și altele, după User-Agent", Max: 1, Window: 60, On: true, Unit: "cereri"},
	{Key: "web_flood", Name: "Flood de cereri", Desc: "prea multe cereri HTTP de la un IP (flood sau copierea site-ului)", Max: 1500, Window: 60, On: true, Unit: "cereri"},
	{Key: "web_ai", Name: "Crawlere AI", Desc: "GPTBot, ClaudeBot, CCBot, Bytespider și altele care copiază conținutul", Max: 1, Window: 60, On: false, Unit: "cereri"},
}

// RuleName returns the display name of a rule key (also for bans that do
// not come from a rule).
func RuleName(key string) string {
	for _, r := range Rules {
		if r.Key == key {
			return r.Name
		}
	}
	switch key {
	case "manual":
		return "Manual"
	case "login":
		return "Login în panel / SFTP"
	case "retry":
		return "Insistă cât e blocat"
	case "leak":
		return "Fișier sensibil expus"
	case FloodKind:
		return "Trafic neobișnuit de mare (posibil DDoS)"
	}
	return key
}

// RuleSet is the administrator's setting of a rule.
type RuleSet struct {
	On     bool `json:"on"`
	Max    int  `json:"max"`
	Window int  `json:"window"`
}

// Settings is everything the Protecție page can change.
type Settings struct {
	Mode  string             `json:"mode"`
	Rules map[string]RuleSet `json:"rules"`
	// Steps are the ladder's temporary bans, in minutes; the next one is
	// permanent.
	Steps []int `json:"steps"`
	// Forget: days without offences after which an address starts again
	// from the first step.
	Forget int `json:"forget"`
	// Retry: new connection attempts while on the last temporary step that
	// make the ban permanent (0 = off).
	Retry     int             `json:"retry"`
	Lists     map[string]bool `json:"lists"`
	Custom    []string        `json:"custom"`
	HideFiles bool            `json:"hide_files"`
	Notify    bool            `json:"notify"`
	// SiteAlert: which attacks on a site its owner and the administrator are
	// told about at once (AlertBig, AlertAll, AlertOff).
	SiteAlert string `json:"site_alert"`
	// SiteFlood: requests per minute on one site, from everybody together,
	// that may be a flood.
	SiteFlood int `json:"site_flood"`
}

const settingKey = "shield"

// Defaults are the settings of a new install.
func Defaults() Settings {
	s := Settings{Mode: ModeBlock, Rules: map[string]RuleSet{}, Steps: []int{30, 240, 1440}, Forget: 30,
		Retry: 30, Lists: map[string]bool{}, HideFiles: true, Notify: true, SiteAlert: AlertBig, SiteFlood: 3000}
	for _, r := range Rules {
		s.Rules[r.Key] = RuleSet{On: r.On, Max: r.Max, Window: r.Window}
	}
	for _, l := range Lists {
		s.Lists[l.Key] = l.On
	}
	return s
}

// LoadSettings reads the settings; whatever is missing or out of range
// takes its default.
func LoadSettings(st *store.Store) Settings {
	def := Defaults()
	raw := st.Setting(settingKey)
	if raw == "" {
		return def
	}
	s := Defaults()
	if json.Unmarshal([]byte(raw), &s) != nil {
		return def
	}
	s.normalize()
	return s
}

func (s *Settings) normalize() {
	def := Defaults()
	if s.Mode != ModeBlock && s.Mode != ModeMonitor && s.Mode != ModeOff {
		s.Mode = def.Mode
	}
	rules := map[string]RuleSet{}
	for _, d := range Rules {
		r, ok := s.Rules[d.Key]
		if !ok {
			r = def.Rules[d.Key]
		}
		if r.Max < 1 || r.Max > 100000 {
			r.Max = d.Max
		}
		if r.Window < 10 || r.Window > 86400 || d.Kernel {
			r.Window = d.Window
		}
		rules[d.Key] = r
	}
	s.Rules = rules
	if len(s.Steps) != 3 {
		s.Steps = def.Steps
	}
	for i, m := range s.Steps {
		if m < 1 || m > 525600 {
			s.Steps = def.Steps
			break
		}
		if i > 0 && m < s.Steps[i-1] {
			s.Steps = def.Steps
			break
		}
	}
	if s.Forget < 1 || s.Forget > 3650 {
		s.Forget = def.Forget
	}
	if s.Retry < 0 || s.Retry > 100000 {
		s.Retry = def.Retry
	}
	if s.SiteAlert != AlertBig && s.SiteAlert != AlertAll && s.SiteAlert != AlertOff {
		s.SiteAlert = def.SiteAlert
	}
	if s.SiteFlood < MinSiteFlood || s.SiteFlood > MaxSiteFlood {
		s.SiteFlood = def.SiteFlood
	}
	lists := map[string]bool{}
	for _, l := range Lists {
		on, ok := s.Lists[l.Key]
		if !ok {
			on = l.On
		}
		lists[l.Key] = on
	}
	s.Lists = lists
	var custom []string
	for _, u := range s.Custom {
		if ValidListURL(u) == nil && len(custom) < maxCustomLists {
			custom = append(custom, u)
		}
	}
	s.Custom = custom
}

// Save stores the settings.
func (s Settings) Save(st *store.Store) error {
	s.normalize()
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return st.SetSetting(settingKey, string(b))
}

// Step returns how long the ban of a level (1, 2, ...) lasts; 0 = permanent.
func (s Settings) Step(level int) time.Duration {
	if level < 1 {
		level = 1
	}
	if level > len(s.Steps) {
		return 0
	}
	return time.Duration(s.Steps[level-1]) * time.Minute
}

// ValidListURL checks the address of a custom list.
func ValidListURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(raw) > 500 {
		return fmt.Errorf("adresă de listă invalidă (doar https://): %s", raw)
	}
	return nil
}

// --- what a web request looks like ---

// The patterns are deliberately specific: a visitor of a healthy site never
// asks for these.
var (
	probeRe = regexp.MustCompile(`(?i)(` + strings.Join([]string{
		`/\.(env|git/|git$|svn/|hg/|aws/|ssh/|docker/|kube/|vscode/(sftp|settings)|htpasswd|npmrc|bash_history|DS_Store)`,
		`/(wp-config|configuration|config|settings|database|db)\.(php|inc|ya?ml|json)\.?(bak|old|save|swp|txt|orig|~)`,
		`/(dump|backup|database|db|mysql|www|site|public_html|localhost)\.(sql|zip|rar|7z|tar|tgz|sql\.gz|tar\.gz|bak)$`,
		`/vendor/phpunit/`, `/eval-stdin\.php`, `/(phpmyadmin|pma|myadmin|mysqladmin|adminer[^/]*\.php)(/|$)`,
		`/(shell|cmd|c99|r57|wso|alfa|b374k|webshell|0x|xleet|lock360|wp-conflg|alfacgiapi/perl)\.(php[57]?|phtml|alfa)$`,
		`/(boaform|hnap1|goform|cgi-bin/(luci|\.|%2e|php|test|authlogin)|setup\.cgi|shell\?|sdk/weblanguage|portal/redlion)`,
		`/actuator/(env|heapdump|gateway|health$)`, `/(solr/admin|_ignition/execute-solution|telescope/requests|manager/html|jenkins/login|owa/auth/|ecp/|remote/(login|fgt_lang)|dana-na/|global-protect/|\+cscoe\+)`,
		`/(phpinfo|info)\.php$`, `/server-status$`, `wlwmanifest\.xml$`, `/\.well-known/[^/]+\.php$`,
		`/wp-content/(plugins|themes|uploads)/[^?]*/(shell|cmd|up|upload|wp-file-manager/lib/php/connector\.minimal)\.php`,
	}, "|") + `)`)

	attackRe = regexp.MustCompile(`(?i)(` + strings.Join([]string{
		`\.\./\.\./`, `\.\.\\\.\.\\`, `/etc/(passwd|shadow)`, `/proc/self/(environ|cmdline)`, `boot\.ini`, `win\.ini`,
		`union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select`, `(sleep|benchmark|pg_sleep|extractvalue|updatexml)\s*\(\s*[\d'"]`, `waitfor\s+delay\s+'`, `information_schema\.`, `'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d`, `into\s+(out|dump)file`,
		`\$\{jndi:`, `\$\{[^}]{0,40}(lower|upper|env|sys):`,
		`<script[\s>]`, `php://(input|filter)`, `(data|expect|phar)://`, `allow_url_include`, `auto_prepend_file`, `call_user_func_array`, `invokefunction&`,
		`(;|\||%60|` + "`" + `|\$\()\s*(wget|curl|nc|bash|sh|chmod|busybox|powershell)\s+[\w./-]`, `(base64_decode|eval|assert|passthru|shell_exec)\s*\(`,
		`%00`, `\x00`,
	}, "|") + `)`)

	toolRe = regexp.MustCompile("(?i)" + bots.Expr(bots.Tools))

	aiRe = regexp.MustCompile(`(?i)(GPTBot|ClaudeBot|anthropic-ai|CCBot|Bytespider|Amazonbot|meta-externalagent|PerplexityBot|cohere-ai|Diffbot|ImagesiftBot|omgili|Timpibot|Applebot-Extended|Google-Extended|DataForSeoBot)`)

	// searchBotRe: engines whose address is confirmed through DNS before a
	// web ban (a real Googlebot crawling old links makes many 404s).
	searchBotRe = regexp.MustCompile(`(?i)(googlebot|google-inspectiontool|adsbot-google|bingbot|yandexbot|yandex\.com/bots|applebot|duckduckbot|baiduspider)`)

	assetRe = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|webp|avif|svg|ico|css|js|mjs|map|woff2?|ttf|eot|mp4|webm|mp3|pdf)$`)
)

// LeakPath reports whether a successful answer to path may be a secret
// given away (confirmed by leakContent before anyone is told).
var leakPathRe = regexp.MustCompile(`(?i)(/\.env[^/]*|/\.git/(config|HEAD)|/\.htpasswd|/\.aws/credentials|/\.ssh/[^/]+|\.sql|/wp-config\.php\.[a-z~]+|/(phpinfo|info)\.php)$`)

var leakContentRe = regexp.MustCompile(`(?m)(^\s*(export )?[A-Z][A-Z0-9_]{2,}\s*=|^\[core\]|^ref: refs/|^-----BEGIN |aws_secret_access_key|^(CREATE|INSERT INTO|DROP) |^-- (MySQL|MariaDB|PostgreSQL)|define\(\s*'DB_|<title>PHP [\d.]+ - phpinfo|^[^\s:]+:\$(apr1|2y|6)\$)`)
