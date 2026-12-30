package shield

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/vadikonline1/shared-hosting/internal/bots"
)

// Event is one offence seen in a log.
type Event struct {
	IP     netip.Addr
	Rule   string
	Detail string // what was seen, for the journal
	// Distinct: only different values count (site scans).
	Distinct string
	// Proxied: the visitor came through Cloudflare, so the firewall never
	// sees their address and OpenLiteSpeed must refuse them.
	Proxied bool
	Agent   string // User-Agent of web requests
	Site    string // slug of the site it was aimed at ("" = none)
}

// All the text in a log line that a stranger chooses (user names, HELO,
// URLs) may imitate the rest of the line to get someone else blocked, so
// each expression is anchored on what the service itself writes last.
var (
	sshFailRe   = regexp.MustCompile(`^Failed (?:password|keyboard-interactive/pam|none) for .* from (\S+) port \d+ ssh2$`)
	sshCloseRe  = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:invalid|authenticating) user .* (\S+) port \d+ \[preauth\]$`)
	sshMaxRe    = regexp.MustCompile(`^error: maximum authentication attempts exceeded for .* from (\S+) port \d+ ssh2 \[preauth\]$`)
	sshProbeRe  = regexp.MustCompile(`^(?:banner exchange: Connection from|Unable to negotiate with) (\S+) port \d+: (?:invalid format|no matching .*)$`)
	sshProbe2Re = regexp.MustCompile(`^Connection (?:closed|reset) by (\S+) port \d+ \[preauth\]$`)

	dovecotRe  = regexp.MustCompile(`^(imap|pop3|submission|managesieve)-login: .*\(auth failed, \d+ attempts.*, rip=([0-9a-fA-F:.]+), lip=`)
	eximAuthRe = regexp.MustCompile(`authenticator failed for (?:\([^)]*\) |\S+ (?:\([^)]*\) )?)?\[([0-9a-fA-F:.]+)\](?::\d+)?(?: I=\[[^\]]*\](?::\d+)?)?(?: Ci=\S+)?: 535 `)
	eximHostRe = regexp.MustCompile(`^(?:H=)?(?:\S+ )?(?:\([^)]*\) )?\[([0-9a-fA-F:.]+)\](?::\d+)?(?: |$)`)
)

func addr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return a, false
	}
	return a.Unmap(), true
}

// ParseSSH reads a message of sshd.
func ParseSSH(msg string) (Event, bool) {
	msg = strings.TrimSpace(msg)
	for _, re := range []*regexp.Regexp{sshFailRe, sshCloseRe, sshMaxRe, sshProbeRe, sshProbe2Re} {
		if m := re.FindStringSubmatch(msg); m != nil {
			if ip, ok := addr(m[1]); ok {
				return Event{IP: ip, Rule: "ssh", Detail: clip(msg)}, true
			}
		}
	}
	return Event{}, false
}

// ParseDovecot reads a message of Dovecot's login processes.
func ParseDovecot(msg string) (Event, bool) {
	if m := dovecotRe.FindStringSubmatch(strings.TrimSpace(msg)); m != nil {
		if ip, ok := addr(m[2]); ok {
			return Event{IP: ip, Rule: "mail_auth", Detail: strings.ToUpper(m[1]) + ": autentificare eșuată"}, true
		}
	}
	return Event{}, false
}

// ParseExim reads a line of Exim's main log ("2026-12-25 10:00:00 text").
func ParseExim(line string) (Event, bool) {
	if len(line) < 21 || line[4] != '-' || line[10] != ' ' {
		return Event{}, false
	}
	t := line[20:]
	if m := eximAuthRe.FindStringSubmatch(t); m != nil {
		if ip, ok := addr(m[1]); ok {
			return Event{IP: ip, Rule: "mail_auth", Detail: "SMTP: autentificare eșuată"}, true
		}
	}
	why := ""
	rest := t
	switch {
	case strings.HasPrefix(t, "H=") && strings.Contains(t, " rejected RCPT "):
		// The reason follows the last ">: ", after the attacker's address.
		_, why, _ = cutLast(t, ">: ")
		switch {
		case strings.HasPrefix(why, "Relay interzis"):
			why = "încercare de relay"
		case strings.Contains(why, "nrouteable") || strings.Contains(why, "nknown user") || strings.Contains(why, "nu există"):
			why = "adresă inexistentă"
		case strings.HasPrefix(why, "Adresă invalidă"):
			why = "adresă invalidă"
		default:
			return Event{}, false
		}
	case strings.HasPrefix(t, "SMTP protocol synchronization error"), strings.HasPrefix(t, "SMTP call from "), strings.HasPrefix(t, "SMTP syntax error"), strings.HasPrefix(t, "SMTP protocol error"):
		why = "eroare de protocol SMTP"
		i := strings.LastIndex(t, " H=")
		if j := strings.Index(t, "SMTP call from "); i < 0 && j == 0 {
			rest = strings.TrimPrefix(t, "SMTP call from ")
		} else if i < 0 {
			return Event{}, false
		} else {
			rest = t[i+1:]
		}
	default:
		return Event{}, false
	}
	m := eximHostRe.FindStringSubmatch(rest)
	if m == nil {
		return Event{}, false
	}
	ip, ok := addr(m[1])
	if !ok {
		return Event{}, false
	}
	return Event{IP: ip, Rule: "smtp_abuse", Detail: "SMTP: " + why}, true
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// Request is one line of the web log written for the shield
// (ols.ShieldLogFormat): ip|status|vhost|request line|user agent|cf ip.
type Request struct {
	IP      netip.Addr
	Status  int
	VHost   string
	Proxied bool
	Method  string
	URI     string // as sent
	Path    string // decoded, without query
	Agent   string
}

// ParseWeb reads a line of the shield's web log.
func ParseWeb(line string) (Request, bool) {
	var r Request
	line = strings.TrimSpace(line)
	if n := len(line); n >= 2 && line[0] == '"' && line[n-1] == '"' {
		line = line[1 : n-1]
	}
	p := strings.SplitN(line, "|", 4)
	if len(p) != 4 {
		return r, false
	}
	ip, ok := addr(p[0])
	if !ok {
		return r, false
	}
	r.IP = ip
	r.Status, _ = strconv.Atoi(p[1])
	r.VHost = p[2]
	// The URL may contain "|" but no space: the request ends at the first
	// " HTTP/x|". The address from Cloudflare is after the last "|"; OLS
	// already took it as the visitor's when it came from Cloudflare, so
	// anything else there was made up by the visitor.
	req, ua := p[3], ""
	if i := strings.LastIndexByte(req, '|'); i >= 0 {
		cf, ok := addr(strings.TrimSpace(req[i+1:]))
		r.Proxied = ok && cf == ip
		req = req[:i]
	}
	if i := strings.Index(req, " HTTP/"); i >= 0 {
		if j := strings.IndexByte(req[i:], '|'); j >= 0 {
			req, ua = req[:i], req[i+j+1:]
		} else {
			req = req[:i]
		}
	} else if i := strings.LastIndexByte(req, '|'); i >= 0 {
		req, ua = req[:i], req[i+1:]
	}
	r.Agent = ua
	r.Method, r.URI, _ = strings.Cut(req, " ")
	path, _, _ := strings.Cut(r.URI, "?")
	r.Path = unescape(path)
	return r, true
}

// unescape decodes %xx, twice (double encoding hides attacks); what cannot
// be decoded stays as it is.
func unescape(s string) string {
	for i := 0; i < 2 && strings.IndexByte(s, '%') >= 0; i++ {
		d, err := url.PathUnescape(s)
		if err != nil {
			break
		}
		s = d
	}
	return s
}

// Site is the site's slug ("" for the panel and webmail).
func (r Request) Site() string {
	if s, ok := strings.CutPrefix(r.VHost, "site_"); ok {
		s, _, _ = strings.Cut(s, "-") // site_<slug>-h<id>: another domain of the site
		return s
	}
	return ""
}

var dbToolRe = regexp.MustCompile(`^/dbadmin/[0-9]+(-full)?/`)

// dbTool: a request for phpMyAdmin or pgAdmin in the panel. SQL in the
// address is normal there, and without a panel session nothing gets past
// the panel's login.
func (r Request) dbTool() bool {
	return (r.VHost == "hpanel" || strings.HasPrefix(r.VHost, "panel_")) && dbToolRe.MatchString(r.Path)
}

// Events lists the offences of a request.
func (r Request) Events() []Event {
	base := Event{IP: r.IP, Proxied: r.Proxied, Agent: r.Agent, Site: r.Site()}
	where := r.VHost
	if s := r.Site(); s != "" {
		where = s
	}
	base.Detail = clip(where + ": " + r.Method + " " + r.URI + " → " + strconv.Itoa(r.Status))
	add := func(out []Event, rule string) []Event {
		e := base
		e.Rule = rule
		return append(out, e)
	}
	out := add(nil, "web_flood")
	lpath := strings.ToLower(r.Path)
	full := r.Path
	if _, q, ok := strings.Cut(r.URI, "?"); ok {
		full += "?" + strings.ReplaceAll(unescape(q), "+", " ")
	}
	if rule := agentRule(r.Agent); rule != "" {
		out = add(out, rule)
	}
	if r.dbTool() {
		return out
	}
	switch {
	case maybeAttack(full) && attackRe.MatchString(full), strings.Contains(r.Agent, "${jndi:"), strings.Contains(r.Agent, "() {"),
		r.Method == "CONNECT", strings.HasPrefix(r.URI, "http://") && r.Status >= 400:
		out = add(out, "web_attack")
	case r.Status >= 400 && probeRe.MatchString(r.Path):
		// Answers below 400 mean the site really has that address.
		out = add(out, "web_probe")
	}
	// A robot refused by name (403) goes on through the site's links: that is
	// not a scan, and its address may be welcome on another site.
	named := r.Status == 403 && !slices.Contains([]string{"", "bad"}, bots.Match(r.Agent).Kind)
	if (r.Status == 404 || r.Status == 403 || r.Status == 400) && !named && !assetRe.MatchString(lpath) {
		e := base
		e.Rule, e.Distinct = "web_scan", r.VHost+r.Path
		out = append(out, e)
	}
	if r.Method == "POST" {
		switch {
		// WordPress answers a wrong password with the form again (200) and
		// a correct one with a redirect. The webmail answers
		// 203 to a wrong one (install/webmail/include.php).
		case strings.HasSuffix(lpath, "/wp-login.php") && (r.Status == 200 || r.Status == 403):
			out = add(out, "web_login")
		case strings.HasPrefix(r.VHost, "webmail") && r.Status == 203:
			out = add(out, "web_login")
		case strings.HasSuffix(lpath, "/xmlrpc.php"):
			out = add(out, "web_xmlrpc")
		}
	}
	return out
}

// Most requests are ordinary: these two spare them the slow expressions.

var (
	agentMu    sync.Mutex
	agentCache = map[string]string{}
)

// agentRule is the rule a User-Agent breaks, remembered because the same
// few repeat all day.
func agentRule(ua string) string {
	if len(ua) > 500 {
		ua = ua[:500]
	}
	agentMu.Lock()
	defer agentMu.Unlock()
	rule, ok := agentCache[ua]
	if !ok {
		switch {
		case toolRe.MatchString(ua):
			rule = "web_tool"
		case aiRe.MatchString(ua):
			rule = "web_ai"
		}
		if len(agentCache) >= 5000 {
			clear(agentCache)
		}
		agentCache[strings.Clone(ua)] = rule
	}
	return rule
}

var attackHints = []string{"..", "union", "/etc/", "/proc/", ".ini", "://", "file", "delay", "information_schema", "allow_url", "auto_prepend", "call_user", "invokefunction"}

// maybeAttack: every pattern of attackRe needs one of these.
func maybeAttack(s string) bool {
	if strings.ContainsAny(s, "'\"<>$(){};|`\\%\x00") {
		return true
	}
	s = strings.ToLower(s)
	for _, h := range attackHints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

// clip makes text from a log safe and short enough for the journal.
func clip(s string) string {
	s = strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f || c == 0xfffd {
			return '?'
		}
		return c
	}, strings.ToValidUTF8(s, "?"))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}

// journalLine is what "journalctl -o json" prints. MESSAGE is an array of
// bytes when it is not valid text.
type journalLine struct {
	Unit    string          `json:"_SYSTEMD_UNIT"`
	Message json.RawMessage `json:"MESSAGE"`
}

// ParseJournal reads one JSON line of the journal. The unit is a trusted
// field: a site's own process cannot pretend to be sshd.
func ParseJournal(line []byte) (Event, bool) {
	var j journalLine
	if json.Unmarshal(line, &j) != nil {
		return Event{}, false
	}
	var msg string
	if json.Unmarshal(j.Message, &msg) != nil {
		var ints []int
		if json.Unmarshal(j.Message, &ints) != nil {
			return Event{}, false
		}
		b := make([]byte, len(ints))
		for i, v := range ints {
			b[i] = byte(v)
		}
		msg = string(b)
	}
	switch {
	case strings.HasPrefix(j.Unit, "ssh"):
		return ParseSSH(msg)
	case j.Unit == "dovecot.service":
		return ParseDovecot(msg)
	}
	return Event{}, false
}
