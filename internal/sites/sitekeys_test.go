package sites

import (
	"strings"
	"testing"
)

func TestParseKey(t *testing.T) {
	const code, ycode = "0123456789ABCDEF0123456789abcdef", "0a1b2c3d4e5f6071"
	for _, c := range []struct {
		engine, in string
		dns        bool
		kind, name string
		value      string // part of it
	}{
		{"google", " google-site-verification=abc_DEF-123 ", false, "txt", "a.ro", "google-site-verification=abc_DEF-123"},
		{"google", `<meta name="google-site-verification" content="abc_DEF-123" />`, true, "meta", "google-site-verification", "abc_DEF-123"},
		{"google", `<META content='abc_DEF-123' name='google-site-verification'>`, true, "meta", "google-site-verification", "abc_DEF-123"},
		{"google", "google0123456789abcdef.html", true, "file", "google0123456789abcdef.html", "google-site-verification: google0123456789abcdef.html"},
		{"google", "abc_DEF-123", true, "", "", ""}, // which method?
		{"google", `<meta name="msvalidate.01" content="` + code + `">`, true, "", "", "pentru Bing"},
		{"bing", `<meta name="msvalidate.01" content="` + code + `" />`, true, "meta", "msvalidate.01", code},
		{"bing", `<?xml version="1.0"?><users><user>` + code + `</user></users>`, true, "file", "BingSiteAuth.xml", strings.ToUpper(code)},
		{"bing", code + " CNAME verify.bing.com", true, "cname", strings.ToLower(code) + ".a.ro", "verify.bing.com"},
		{"yandex", "yandex-verification: " + ycode, true, "txt", "a.ro", "yandex-verification: " + ycode},
		{"yandex", `<meta name="yandex-verification" content="` + ycode + `" />`, true, "txt", "a.ro", "yandex-verification: " + ycode},
		{"yandex", ycode, false, "file", "yandex_" + ycode + ".html", "Verification: " + ycode},
		{"baidu", `<meta name="baidu-site-verification" content="codeva-Ab12Cd34" />`, true, "meta", "baidu-site-verification", "codeva-Ab12Cd34"},
		{"naver", `<meta name="naver-site-verification" content="` + code + `" />`, true, "meta", "naver-site-verification", code},
		{"naver", `<meta name="naver-site-verification" content="x'); system('id" />`, true, "", "", ""},
		{"baidu", `"><script>`, true, "", "", ""},
		{"yandex", "", true, "", "", ""},
	} {
		k, err := parseKey(engine(c.engine), "a.ro", c.in, c.dns)
		if c.kind == "" {
			if err == nil || !strings.Contains(err.Error(), c.value) {
				t.Errorf("%s %q: %+v %v", c.engine, c.in, k, err)
			}
			continue
		}
		if c.kind == "meta" && c.engine == "bing" {
			c.value = strings.TrimSpace(c.value)
		}
		if err != nil || k.Kind != c.kind || k.Name != c.name || !strings.Contains(k.Value, c.value) {
			t.Errorf("%s %q: %+v %v", c.engine, c.in, k, err)
		}
	}
}
