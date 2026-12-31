package waf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestFiles(t *testing.T) {
	f := Files("/x/waf", "/x/waf.log")
	main := string(f[MainFile])
	at := func(s string) int {
		i := strings.Index(main, s)
		if i < 0 {
			t.Fatalf("main.conf lacks %q", s)
		}
		return i
	}
	if strings.Contains(main, "%!") || !(at("SecAuditLog /x/waf.log") < at("WORDPRESS-EXCLUSIONS") && at("Include /x/waf/REQUEST-901") < at("id:9900110") &&
		at("id:9900110") < at("REQUEST-920") && at("REQUEST-942") < at("REQUEST-949")) {
		t.Error(main)
	}
	data := regexp.MustCompile(`@(?:pmFromFile|pmf|ipMatchFromFile) ([^"]+)"`)
	ids := map[string]string{}
	for n, b := range f {
		s := string(b)
		if !strings.HasSuffix(n, ".conf") {
			continue
		}
		if strings.Contains(s, "PARANOIA_LEVEL \"@lt 2\"") || strings.Contains(s, "paranoia-level/2") {
			t.Errorf("%s: higher levels left", n)
		}
		for _, m := range data.FindAllStringSubmatch(s, -1) {
			for _, d := range strings.Fields(m[1]) {
				if f[d] == nil {
					t.Errorf("%s needs %s", n, d)
				}
			}
		}
		for _, m := range regexp.MustCompile(`skipAfter:([A-Z0-9-]+)`).FindAllStringSubmatch(s, -1) {
			if !strings.Contains(s, `SecMarker "`+m[1]+`"`) && !strings.Contains(s, "SecMarker "+m[1]) {
				t.Errorf("%s: no marker %s", n, m[1])
			}
		}
		for _, m := range regexp.MustCompile(`\bid:'?(\d+)`).FindAllStringSubmatch(s, -1) {
			if o := ids[m[1]]; o != "" {
				t.Errorf("rule %s in %s and %s", m[1], o, n)
			}
			ids[m[1]] = n
		}
	}
	for _, id := range []string{"941100", "942100", "932160", "930120", "933100", "934100", "944150", "920450", "901181", "949110"} {
		if ids[id] == "" {
			t.Errorf("rule %s is missing", id)
		}
	}
	if !strings.Contains(string(f["REQUEST-901-INITIALIZATION.conf"]), Version) || !strings.Contains(main, "crs_setup_version="+strings.ReplaceAll(Version, ".", "")) {
		t.Error("Version is not that of the rules")
	}
}

func TestSkips(t *testing.T) {
	in := "942100 /a.php\n942100 /a.php\n920300 /b\n941100\n949110 /x\nx /y\n941100 /a\"b\n941100 /%{tx.a}\n"
	got := ParseSkips(in)
	if FormatSkips(got) != "942100 /a.php\n920300" {
		t.Fatalf("%q", FormatSkips(got))
	}
	r := SiteRules("a_ro", Block, true, append(got, Skip{941100, "/\" \"id:1,deny"}))
	if !strings.Contains(r, `@streq /a.php" "id:9901000,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"`) || !strings.Contains(r, "SecRuleRemoveById 920300\n") ||
		!strings.Contains(r, "deny,status:403") || strings.Contains(r, "id:1,") {
		t.Error(r)
	}
	if m := SiteRules("a_ro", Monitor, true, nil); strings.Contains(m, "deny") || !strings.Contains(m, "a_ro monitor") {
		t.Error(m)
	}
	for _, x := range []string{SiteRules("a_ro", Off, true, nil), SiteRules("a'b", Block, true, nil), SiteRules("a", "", true, nil)} {
		if x != "" {
			t.Error(x)
		}
	}
}

const line = `{"transaction":{"client_ip":"203.0.113.9","request":{"method":"POST","http_version":"1.1","hostname":"x","uri":"/c.php?t=1"},"response":{"http_code":403},"messages":[` +
	`{"message":"XSS","details":{"match":"detected XSS using libinjection.","ruleId":"941100","data":"Matched Data: XSS data found within ARGS:msg: <script>secret</script>","severity":"2"}},` +
	`{"message":"XSS","details":{"match":"Matched \"Operator 'Rx' with parameter 'x' against variable ` + "`ARGS:msg'" + ` (Value: 'secret' )","ruleId":"941110","data":"","severity":"2"}},` +
	`{"message":"SQL","details":{"match":"","ruleId":"942100","data":"","severity":"2"}},` +
	`{"message":"hpanel-waf","details":{"match":"","ruleId":"9900900","data":"a_ro block 203.0.113.9","severity":"0"}}]}}`

func TestParse(t *testing.T) {
	h, ok := Parse(line)
	if !ok || h.Site != "a_ro" || !h.Blocked || !h.Proxied || h.Kind != "xss" || h.Path != "/c.php" || h.IP.String() != "203.0.113.9" || len(h.Rules) != 3 ||
		h.Rules[0] != (Rule{941100, "ARGS:msg"}) || h.Rules[1].Where != "ARGS:msg" {
		t.Fatalf("%+v", h)
	}
	if h, _ := Parse(strings.Replace(line, "a_ro block 203.0.113.9", "b_ro monitor block 203.0.113.9", 1)); h.Blocked || h.Proxied || h.Site != "b_ro" {
		t.Errorf("%+v", h)
	}
	// A visitor who writes the verdict in a form does not make one.
	for _, bad := range []string{"", "{", strings.Replace(line, `"9900900"`, `"942100"`, 1), strings.Replace(line, `"message":"hpanel-waf"`, `"message":"x"`, 1), strings.Replace(line, "203.0.113.9", "x", 1)} {
		if _, ok := Parse(bad); ok {
			t.Errorf("read: %.80s", bad)
		}
	}
}

func TestSync(t *testing.T) {
	d := filepath.Join(t.TempDir(), "waf")
	w := func(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }
	f := map[string][]byte{"a": []byte("1"), "b": []byte("2")}
	if c, err := Sync(d, f, w); err != nil || !c {
		t.Fatal(c, err)
	}
	if c, err := Sync(d, f, w); err != nil || c {
		t.Fatal("changed again", err)
	}
	delete(f, "b")
	if c, _ := Sync(d, f, w); !c {
		t.Error("nothing removed")
	}
	if _, err := os.Stat(filepath.Join(d, "b")); err == nil {
		t.Error("b stays")
	}
}
