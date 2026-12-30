// Package bots recognises unwanted robots by the name they send (User-Agent)
// and writes the web server's rules that refuse them. A robot that hides its
// name is not caught here: package shield finds those by what they do.
package bots

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Kind is a group of robots a site refuses or lets in as a whole.
type Kind struct {
	Key, Name, Desc string
	// Default: refused until the administrator or the site chooses otherwise.
	Default bool
	Names   []string
}

// Tools are attack and scanning programs. The shield blocks their address.
var Tools = []string{
	"sqlmap", "nikto", "nuclei", "wpscan", "zgrab", "masscan", "nmap scripting", "dirbuster", "gobuster", "feroxbuster", "ffuf", "wfuzz",
	"acunetix", "nessus", "openvas", "netsparker", "arachni", "havij", "jorgee", "l9explore", "l9tcpid", "w3af", "joomscan", "commix", "hydra",
	"morfeus", "zmeu", "libredtail", "xfa1", "visionheight", "expanse, a palo", "censysinspect", "internetmeasurement", "leakix", "odin;", "modat", "genomecrawler",
}

// Kinds in the order the pages show them. Search engines and the programs
// that make link previews (Googlebot, Bingbot, facebookexternalhit…) are in
// none, nor are general HTTP clients such as curl, which applications and
// payment services use to call a site.
var Kinds = []Kind{
	{Key: "bad", Name: "Boți răi", Default: true,
		Desc: "Programe care caută vulnerabilități, copiază site-ul întreg sau adună adrese de e-mail (sqlmap, nikto, wpscan, HTTrack, EmailSiphon).",
		Names: slices.Concat(Tools, []string{"HTTrack", "WebCopier", "WebZIP", "WebReaper", "WebStripper", "SiteSnagger", "Offline Explorer", "Teleport Pro",
			"EmailCollector", "EmailSiphon", "EmailWolf", "ExtractorPro", "Scrapy"})},
	{Key: "ai", Name: "Crawlere AI", Default: true,
		Desc: "Copiază conținutul pentru antrenarea inteligenței artificiale (GPTBot, ClaudeBot, CCBot, Bytespider, Meta-ExternalAgent, Amazonbot). Nu aduc vizitatori.",
		Names: []string{"GPTBot", "ClaudeBot", "anthropic-ai", "Claude-Web", "CCBot", "Bytespider", "TikTokSpider", "Amazonbot", "meta-externalagent", "FacebookBot",
			"cohere-ai", "cohere-training-data-crawler", "Diffbot", "ImagesiftBot", "omgili", "Timpibot", "AI2Bot", "PanguBot", "Kangaroo Bot", "img2dataset",
			"DeepSeekBot", "ChatGLM-Spider", "Google-CloudVertexBot"}},
	{Key: "aisearch", Name: "Căutare și asistenți AI",
		Desc:  "Citesc o pagină ca să răspundă cuiva și pun link spre ea (ChatGPT, Claude, Perplexity). Dacă îi blochezi, site-ul nu mai apare în răspunsurile lor.",
		Names: []string{"OAI-SearchBot", "ChatGPT-User", "Claude-SearchBot", "Claude-User", "PerplexityBot", "Perplexity-User", "MistralAI-User", "DuckAssistBot", "YouBot", "meta-externalfetcher"}},
	{Key: "seo", Name: "Boți SEO",
		Desc:  "Analizează site-uri pentru servicii de marketing (Ahrefs, Semrush, Majestic). Nu îi bloca dacă folosești unul din aceste servicii.",
		Names: []string{"AhrefsBot", "AhrefsSiteAudit", "SemrushBot", "SiteAuditBot", "MJ12bot", "DotBot", "rogerbot", "BLEXBot", "DataForSeoBot", "serpstatbot", "Barkrowler", "MegaIndex", "SEOkicks", "ZoominfoBot"}},
}

// Robots is what a site's robots.txt needs for the AI companies that offer
// no name to refuse: Google and Apple read pages for AI with their search
// robots and only obey this file.
const Robots = "User-agent: Google-Extended\nUser-agent: Applebot-Extended\nDisallow: /"

// own is how a WordPress site calls itself: its address, which may contain
// any of the names above, is part of it.
const own = "WordPress/"

// Expr is a case-insensitive expression (without the flag) for names. It has
// no spaces: they would end the pattern in the web server's rules.
func Expr(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strings.ReplaceAll(regexp.QuoteMeta(n), " ", `\s`)
	}
	return "(" + strings.Join(q, "|") + ")"
}

// Set is the keys of the refused kinds.
type Set []string

func (s Set) Has(key string) bool { return slices.Contains(s, key) }

// none is a saved choice to refuse nobody, unlike "" (no choice made).
const none = "-"

// String is the saved form.
func (s Set) String() string {
	if len(s) == 0 {
		return none
	}
	return strings.Join(s, ",")
}

// Parse reads the saved form; ok is false when no choice was saved.
func Parse(v string) (s Set, ok bool) {
	if v == "" {
		return nil, false
	}
	return Clean(strings.Split(v, ",")), true
}

// Clean keeps the known keys, in the order of Kinds.
func Clean(keys []string) Set {
	var s Set
	for _, k := range Kinds {
		if slices.Contains(keys, k.Key) {
			s = append(s, k.Key)
		}
	}
	return s
}

// Default is what a server refuses before the administrator chooses.
func Default() Set {
	var s Set
	for _, k := range Kinds {
		if k.Default {
			s = append(s, k.Key)
		}
	}
	return s
}

// Rules are the rewrite rules that answer 403 to the refused kinds.
// robots.txt stays readable, so that a polite robot learns it is not wanted,
// and so do the files that prove a domain for its certificate.
func Rules(s Set) string {
	var b strings.Builder
	for _, k := range Kinds {
		if !s.Has(k.Key) {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(`RewriteCond %{REQUEST_URI} !^/(robots\.txt$|\.well-known/acme-challenge/)` + "\n" +
			`RewriteCond %{HTTP_USER_AGENT} !^` + own + "\n" +
			`RewriteCond %{HTTP_USER_AGENT} ` + Expr(k.Names) + " [NC]\n" +
			`RewriteRule ^ - [F,L]`)
	}
	return b.String()
}

// Bot is a recognised robot.
type Bot struct{ Kind, Name string }

type matcher struct {
	kind string
	re   *regexp.Regexp
	name map[string]string // lower case -> as listed
}

var (
	matchers = func() []matcher {
		var out []matcher
		for _, k := range Kinds {
			m := matcher{k.Key, regexp.MustCompile("(?i)" + Expr(k.Names)), map[string]string{}}
			for _, n := range k.Names {
				m.name[strings.ToLower(n)] = n
			}
			out = append(out, m)
		}
		return out
	}()

	mu    sync.Mutex
	cache = map[string]Bot{}
)

// Match recognises a User-Agent; the zero Bot means none of the kinds. The
// answers are remembered, because the same few names repeat all day.
func Match(ua string) Bot {
	if len(ua) > 500 {
		ua = ua[:500]
	}
	mu.Lock()
	defer mu.Unlock()
	b, ok := cache[ua]
	if ok {
		return b
	}
	if !strings.HasPrefix(ua, own) {
		for _, m := range matchers {
			if s := m.re.FindString(ua); s != "" {
				b = Bot{m.kind, m.name[strings.ToLower(s)]}
				break
			}
		}
	}
	if len(cache) >= 5000 {
		clear(cache)
	}
	cache[strings.Clone(ua)] = b
	return b
}
