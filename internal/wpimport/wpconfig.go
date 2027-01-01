// Package wpimport brings a WordPress site made on another host into the
// panel: it finds WordPress in an unpacked backup, changes wp-config.php,
// loads the SQL dump with the site's own database account and rewrites the
// old address and path in the data.
package wpimport

import (
	"errors"
	"regexp"
	"sort"
	"strings"
)

// phpToken is a piece of PHP source outside comments.
type phpToken struct {
	start, end int
	kind       byte   // 's' string literal, 'w' word or variable, 'o' one other byte
	text       string // the value of a string literal, else the source
}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// phpTokens splits PHP source, leaving out comments, spaces and the text
// outside <?php ?>.
func phpTokens(src string) []phpToken {
	var out []phpToken
	i := 0
	if j := strings.Index(src, "<?php"); j >= 0 {
		i = j + 5
	} else {
		return nil
	}
	lineEnd := func(from int) int {
		j := strings.IndexAny(src[from:], "\r\n")
		if k := strings.Index(src[from:], "?>"); k >= 0 && (j < 0 || k < j) {
			return from + k
		}
		if j < 0 {
			return len(src)
		}
		return from + j
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case strings.HasPrefix(src[i:], "?>"):
			j := strings.Index(src[i:], "<?php")
			if j < 0 {
				return out
			}
			i += j + 5
		case c == '#' || strings.HasPrefix(src[i:], "//"):
			i = lineEnd(i)
		case strings.HasPrefix(src[i:], "/*"):
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return out
			}
			i += j + 4
		case c == '\'' || c == '"':
			start := i
			var b strings.Builder
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' && i+1 < len(src) {
					i++
					if src[i] != c && src[i] != '\\' && (c != '"' || src[i] != '$') {
						b.WriteByte('\\')
					}
				}
				b.WriteByte(src[i])
			}
			i = min(i+1, len(src))
			out = append(out, phpToken{start, i, 's', b.String()})
		case isWord(c):
			start := i
			for i < len(src) && isWord(src[i]) {
				i++
			}
			out = append(out, phpToken{start, i, 'w', src[start:i]})
		default:
			out = append(out, phpToken{i, i + 1, 'o', src[i : i+1]})
			i++
		}
	}
	return out
}

type define struct {
	name       string
	start, end int // the value's place in the source
	value      string
	literal    bool // value is known: a string or a word such as true
}

// defines finds the define('NAME', value) calls.
func defines(src string) []define {
	t := phpTokens(src)
	var out []define
	for i := 0; i+4 < len(t); i++ {
		if t[i].kind != 'w' || !strings.EqualFold(t[i].text, "define") || t[i+1].text != "(" || t[i+2].kind != 's' ||
			t[i+3].kind != 'o' || t[i+3].text != "," {
			continue
		}
		depth, first, j := 0, i+4, i+4
		for ; j < len(t); j++ {
			if t[j].kind != 'o' {
				continue
			}
			switch t[j].text {
			case "(", "[":
				depth++
			case ")", "]":
				depth--
			}
			if depth < 0 || depth == 0 && t[j].text == "," {
				break
			}
		}
		if j >= len(t) || j == first {
			continue
		}
		d := define{name: t[i+2].text, start: t[first].start, end: t[j-1].end}
		if j == first+1 && t[first].kind != 'o' {
			d.value, d.literal = t[first].text, true
		}
		out = append(out, d)
		i = j
	}
	return out
}

// Config is what the import needs from a wp-config.php.
type Config struct {
	DBName    string
	Prefix    string
	Multisite bool
}

var prefixRe = regexp.MustCompile(`^[A-Za-z0-9_]{0,40}$`)

// ReadConfig reads a wp-config.php without running it.
func ReadConfig(src string) (Config, error) {
	c := Config{}
	for _, d := range defines(src) {
		switch d.name {
		case "DB_NAME":
			if d.literal {
				c.DBName = d.value
			}
		case "MULTISITE":
			c.Multisite = d.literal && !strings.EqualFold(d.value, "false") && d.value != "0"
		}
	}
	t := phpTokens(src)
	found := false
	for i := 0; i+2 < len(t); i++ {
		if t[i].text == "$table_prefix" && t[i+1].text == "=" && t[i+2].kind == 's' {
			c.Prefix, found = t[i+2].text, true
		}
	}
	if !found || !prefixRe.MatchString(c.Prefix) {
		return c, errors.New("wp-config.php nu are un $table_prefix pe care să-l pot citi")
	}
	return c, nil
}

// PHPString quotes s as a PHP literal.
func PHPString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// Settings are the values the new server needs in wp-config.php.
type Settings struct {
	DBName, DBUser, DBPassword, DBHost string
	Domain                             string
}

const requestScheme = "((isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https') || (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http')"

// Rewrite returns src with the database account and the address of the new
// server. Everything else, comments included, stays. A constant that is
// missing (or defined only in another file) is added at the start, where it
// comes first.
func Rewrite(src string, s Settings) (string, error) {
	if !strings.Contains(src, "<?php") {
		return "", errors.New("wp-config.php nu e un fișier PHP")
	}
	// The address follows the request's scheme, as in the panel's own
	// installs: the site works before and after its certificate is issued.
	addr := requestScheme + " . " + PHPString("://"+s.Domain)
	set := []struct {
		name, value string
		keep        bool // only when the file does not say
	}{
		{"DB_NAME", PHPString(s.DBName), false},
		{"DB_USER", PHPString(s.DBUser), false},
		{"DB_PASSWORD", PHPString(s.DBPassword), false},
		{"DB_HOST", PHPString(s.DBHost), false},
		{"WP_HOME", addr, false},
		{"WP_SITEURL", addr, false},
		// PHP and the files have different Linux owners: without this
		// WordPress asks for an FTP account at every update.
		{"FS_METHOD", "'direct'", false},
		{"DISALLOW_FILE_EDIT", "true", true},
	}
	type edit struct {
		start, end int
		text       string
	}
	var edits []edit
	has := map[string]bool{}
	for _, d := range defines(src) {
		has[d.name] = true
		for _, x := range set {
			if x.name == d.name && !x.keep {
				edits = append(edits, edit{d.start, d.end, x.value})
			}
		}
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	for _, e := range edits {
		src = src[:e.start] + e.text + src[e.end:]
	}
	var add strings.Builder
	add.WriteString("\n// Adăugat de hpanel la import.\n")
	add.WriteString("if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https') { $_SERVER['HTTPS'] = 'on'; }\n")
	for _, x := range set {
		if !has[x.name] {
			add.WriteString("define('" + x.name + "', " + x.value + ");\n")
		}
	}
	i := strings.Index(src, "<?php") + 5
	return src[:i] + add.String() + src[i:], nil
}

// Credentials reads the database account back from a wp-config.php.
func Credentials(src string) (s Settings, err error) {
	for _, d := range defines(src) {
		p := map[string]*string{"DB_NAME": &s.DBName, "DB_USER": &s.DBUser, "DB_PASSWORD": &s.DBPassword, "DB_HOST": &s.DBHost}[d.name]
		if p != nil && *p == "" { // PHP keeps the first definition
			*p = d.value
		}
	}
	if s.DBName == "" || s.DBUser == "" || s.DBPassword == "" {
		return s, errors.New("wp-config.php nu are datele de conectare")
	}
	return s, nil
}

// Constant is a define() of a wp-config.php; Value is PHP source.
type Constant struct{ Name, Value string }

// SetConstants returns src with the constants changed. What is missing (or
// only in another file) is added at the start, where it comes first.
func SetConstants(src string, set []Constant) (string, error) {
	if !strings.Contains(src, "<?php") {
		return "", errors.New("wp-config.php nu e un fișier PHP")
	}
	defs := defines(src)
	sort.Slice(defs, func(i, j int) bool { return defs[i].start > defs[j].start })
	has := map[string]bool{}
	for _, d := range defs {
		for _, c := range set {
			if c.Name == d.name {
				has[c.Name] = true
				src = src[:d.start] + c.Value + src[d.end:]
			}
		}
	}
	add := ""
	for _, c := range set {
		if !has[c.Name] {
			add += "\ndefine('" + c.Name + "', " + c.Value + ");"
		}
	}
	i := strings.Index(src, "<?php") + 5
	return src[:i] + add + src[i:], nil
}
