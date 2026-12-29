package phpext

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Values are php.ini directives, by name.
type Values map[string]string

// Field is a directive with its own place in the form.
type Field struct {
	Key, Label, Hint string
	Bool             bool
	re               *regexp.Regexp
}

var (
	sizeRe = regexp.MustCompile(`^(-1|[0-9]{1,12}[KMGkmg]?)$`)
	intRe  = regexp.MustCompile(`^(-1|[0-9]{1,9})$`)
	boolRe = regexp.MustCompile(`^(On|Off)$`)
	zoneRe = regexp.MustCompile(`^[A-Za-z0-9_+/-]{1,60}$`)
)

// Fields are the directives people change most.
var Fields = []Field{
	{Key: "memory_limit", Label: "Memorie pe cerere", Hint: "ex. 256M", re: sizeRe},
	{Key: "upload_max_filesize", Label: "Fișier încărcat, maxim", Hint: "ex. 64M", re: sizeRe},
	{Key: "post_max_size", Label: "Formular trimis, maxim", Hint: "cel puțin cât fișierul încărcat", re: sizeRe},
	{Key: "max_file_uploads", Label: "Fișiere într-un formular", re: intRe},
	{Key: "max_execution_time", Label: "Timp de execuție", Hint: "secunde", re: intRe},
	{Key: "max_input_time", Label: "Timp de citire a cererii", Hint: "secunde", re: intRe},
	{Key: "max_input_vars", Label: "Câmpuri într-un formular", re: intRe},
	{Key: "date.timezone", Label: "Fus orar", Hint: "ex. Europe/Chisinau", re: zoneRe},
	{Key: "display_errors", Label: "Afișează erorile în pagină", Bool: true, re: boolRe},
	{Key: "short_open_tag", Label: "Etichete scurte <?", Bool: true, re: boolRe},
	{Key: "allow_url_fopen", Label: "Deschide adrese web ca fișiere", Bool: true, re: boolRe},
	{Key: "opcache.enable", Label: "OPcache", Bool: true, re: boolRe},
}

// managed directives cannot be set: the panel enforces them for the site's
// isolation, another control has them, or they load code outside it.
var managed = map[string]string{
	"extension": "extensiile se aleg din listă", "zend_extension": "extensiile se aleg din listă",
	"extension_dir": "extensiile se aleg din listă", "enable_dl": "extensiile se aleg din listă",
	"open_basedir": "", "disable_functions": "o schimbă administratorul, la Versiune", "disable_classes": "",
	"upload_tmp_dir": "", "session.save_path": "", "sys_temp_dir": "", "sendmail_path": "",
	"imap.enable_insecure_rsh": "",
}

var managedPrefix = []string{"mail.", "ffi.", "opcache.preload", "opcache.file_cache", "opcache.lockfile_path", "opcache.error_log"}

var (
	directiveRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*$`)
	sectionRe   = regexp.MustCompile(`^\[[A-Za-z0-9 _.-]*\]$`)
	errLevelRe  = regexp.MustCompile(`^(-?[0-9]{1,9}|~?E_[A-Z_]{1,30}(\s*[&|^]\s*~?E_[A-Z_]{1,30})*)$`)
	bareRe      = regexp.MustCompile(`(?i)^(on|off|yes|no|true|false)$`)
)

// Managed says why a directive cannot be set ("" = it can).
func Managed(key string) string {
	key = strings.ToLower(key)
	why, ok := managed[key]
	for _, p := range managedPrefix {
		ok = ok || strings.HasPrefix(key, p)
	}
	switch {
	case !ok:
		return ""
	case why == "":
		return "e fixată de panel, pentru izolarea site-urilor"
	}
	return why
}

// ParseINI reads php.ini text: comments and plain section headers are
// skipped, the last value of a directive wins.
func ParseINI(text string) (Values, error) {
	if len(text) > 32<<10 {
		return nil, fmt.Errorf("php.ini: textul e prea lung (maxim 32 KB)")
	}
	v := Values{}
	for n, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == ';' || l[0] == '#' || sectionRe.MatchString(l) {
			continue
		}
		key, val, ok := strings.Cut(l, "=")
		key = strings.TrimSpace(key)
		if !ok || !directiveRe.MatchString(key) {
			return nil, fmt.Errorf("php.ini, linia %d: aștept „directivă = valoare”", n+1)
		}
		val, err := parseValue(strings.TrimSpace(val))
		if err == nil {
			err = CheckValue(key, val)
		}
		if err != nil {
			return nil, fmt.Errorf("php.ini, linia %d: %w", n+1, err)
		}
		v[key] = normal(key, val)
	}
	return v, nil
}

// normal writes the on/off directives of the form one way.
func normal(key, val string) string {
	for _, f := range Fields {
		if f.Key != key || !f.Bool {
			continue
		}
		switch strings.ToLower(val) {
		case "1", "on", "yes", "true":
			return "On"
		case "", "0", "off", "no", "false":
			return "Off"
		}
	}
	return val
}

func parseValue(s string) (string, error) {
	if s != "" && (s[0] == '"' || s[0] == '\'') {
		end := strings.IndexByte(s[1:], s[0])
		if end < 0 {
			return "", fmt.Errorf("lipsesc ghilimelele de la sfârșit")
		}
		if rest := strings.TrimSpace(s[end+2:]); rest != "" && rest[0] != ';' {
			return "", fmt.Errorf("text după ghilimele")
		}
		return s[1 : end+1], nil
	}
	s, _, _ = strings.Cut(s, ";")
	return strings.TrimSpace(s), nil
}

// CheckValue accepts a directive only when it can be written back as one
// line that means exactly this value.
func CheckValue(key, val string) error {
	if why := Managed(key); why != "" {
		return fmt.Errorf("%s nu se poate seta aici: %s", key, why)
	}
	if len(val) > 1000 {
		return fmt.Errorf("%s: valoare prea lungă", key)
	}
	if strings.ContainsAny(val, "\"\\") || strings.Contains(val, "${") {
		return fmt.Errorf("%s: valoarea nu poate conține ghilimele duble, \\ sau ${", key)
	}
	for _, c := range val {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%s: caracter de control în valoare", key)
		}
	}
	if key == "error_reporting" && !errLevelRe.MatchString(val) {
		return fmt.Errorf("error_reporting: folosește constante E_…, ex. E_ALL & ~E_DEPRECATED")
	}
	for _, f := range Fields {
		if f.Key == key && !f.Bool && !f.re.MatchString(val) {
			return fmt.Errorf("%s: valoare invalidă %q", key, val)
		}
	}
	return nil
}

// Unknown returns the directives this PHP does not have: a typing mistake.
func (p *PHP) Unknown(v Values) []string {
	var out []string
	if len(p.INI) == 0 {
		return nil
	}
	for k := range v {
		if _, ok := p.INI[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// INI writes the values as php.ini lines, sorted.
func (v Values) INI() string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		if val := v[k]; k == "error_reporting" || bareRe.MatchString(val) {
			fmt.Fprintf(&b, "%s = %s\n", k, val)
		} else {
			fmt.Fprintf(&b, "%s = \"%s\"\n", k, val)
		}
	}
	return b.String()
}
