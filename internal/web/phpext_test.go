package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeLSWS installs one PHP whose php binary answers the panel's questions:
// mysqli needs mysqlnd, apcu is optional, ffi only for administrators.
func fakeLSWS(t *testing.T) string {
	lsws := t.TempDir()
	v := filepath.Join(lsws, "lsphp85")
	for _, d := range []string{"bin", "php.d", "ext"} {
		os.MkdirAll(filepath.Join(v, d), 0o755)
	}
	for _, e := range []string{"mysqlnd", "mysqli", "apcu", "ffi"} {
		os.WriteFile(filepath.Join(v, "ext", e+".so"), nil, 0o644)
		os.WriteFile(filepath.Join(v, "php.d", "20-"+e+".ini"), []byte("extension="+e+".so\n"), 0o644)
	}
	os.WriteFile(filepath.Join(v, "bin", "lsphp"), nil, 0o755)
	os.WriteFile(filepath.Join(v, "bin", "php"), []byte(`#!/bin/sh
if [ "$1" = -n ]; then printf '@@b\tCore\n@@d\t`+v+`/ext\n@@s\t`+v+`/php.d\n@@z\t\n'; exit 0; fi
dir="${PHP_INI_SCAN_DIR:-`+v+`/php.d}"
printf '@@i\tmemory_limit\t128M\n@@i\tupload_max_filesize\t2M\n@@i\tpost_max_size\t8M\n@@i\tsession.name\tPHPSESSID\n@@i\tdisplay_errors\t\n'
for e in mysqlnd apcu; do [ -f "$dir/20-$e.ini" ] && printf "@@e\t$e\t1\t\n"; done
[ -f "$dir/20-ffi.ini" ] && printf '@@e\tFFI\t1\t\n'
[ -f "$dir/20-mysqlnd.ini" ] && [ -f "$dir/20-mysqli.ini" ] && printf '@@e\tmysqli\t1\tmysqlnd\n'
printf '@@z\t\n'
`), 0o755)
	return lsws
}

func TestPHPExtensionsPerSite(t *testing.T) {
	e := newEnv(t)
	lsws := fakeLSWS(t)
	m := e.srv.Sites
	m.LSWSDir, m.OLS.PHPBinary, m.PHPIniDir = lsws, filepath.Join(lsws, "lsphp85", "bin", "lsphp"), t.TempDir()
	e.login()
	e.post("/sites", url.Values{"domain": {"a.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"b.ro"}, "kind": {"php"}})
	e.post("/sites", url.Values{"domain": {"c.ro"}, "kind": {"static"}})
	conf := func(slug string) string {
		b, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_"+slug+".conf"))
		return string(b)
	}
	has := func(slug, file string) bool {
		_, err := os.Stat(filepath.Join(m.PHPIniDir, "site_"+slug, "conf.d", file))
		return err == nil
	}
	ini := func(slug string) string {
		b, _ := os.ReadFile(filepath.Join(m.PHPIniDir, "site_"+slug, "conf.d", "zz-2-site.ini"))
		return string(b)
	}
	if !strings.Contains(conf("a_ro"), "PHP_INI_SCAN_DIR="+filepath.Join(m.PHPIniDir, "site_a_ro", "conf.d")) {
		t.Fatalf("vhost:\n%s", conf("a_ro"))
	}
	if strings.Contains(conf("c_ro"), "PHP_INI_SCAN_DIR") || !has("a_ro", "20-mysqli.ini") || has("a_ro", "20-apcu.ini") {
		t.Fatal("wrong defaults")
	}
	_, body := e.get("/sites/1")
	if !strings.Contains(body, `value="mysqli" checked`) || !strings.Contains(body, `value="apcu"`) || strings.Contains(body, `value="apcu" checked`) {
		t.Fatal("extensions not shown")
	}

	// One site changes; the other keeps its configuration.
	before, other := conf("a_ro"), conf("b_ro")
	if _, body = e.post("/sites/1/php/extensions", url.Values{"ext": {"mysqlnd", "mysqli", "apcu"}}); !strings.Contains(body, "Extensiile PHP au fost salvate") {
		t.Fatalf("save: %s", body)
	}
	if !has("a_ro", "20-apcu.ini") || has("b_ro", "20-apcu.ini") || conf("a_ro") == before || conf("b_ro") != other {
		t.Fatal("extension change is not per site")
	}
	if _, body = e.post("/sites/1/php/extensions", url.Values{"ext": {"mysqli"}}); !strings.Contains(body, "mysqli are nevoie de mysqlnd") {
		t.Fatal("dependency not refused")
	}

	// php.ini: common fields and free text; refusals leave the old one.
	e.post("/sites/1/php/ini", url.Values{"memory_limit": {"512M"}, "display_errors": {"On"}, "extra": {"session.name = X"}})
	want := "display_errors = On\nmemory_limit = \"512M\"\nsession.name = \"X\"\n"
	if !strings.HasSuffix(ini("a_ro"), want) || ini("b_ro") != "" {
		t.Fatalf("ini: %q", ini("a_ro"))
	}
	for _, bad := range []url.Values{
		{"extra": {"open_basedir = /"}}, {"extra": {"extension = x.so"}}, {"extra": {"memry_limit = 1G"}}, {"memory_limit": {"1G\nopen_basedir=/"}},
	} {
		if _, body := e.post("/sites/1/php/ini", bad); strings.Contains(body, "a fost salvat") {
			t.Fatalf("accepted %v", bad)
		}
	}
	if !strings.HasSuffix(ini("a_ro"), want) {
		t.Fatal("bad input changed php.ini")
	}
	if _, body = e.get("/sites/1"); !strings.Contains(body, `name="memory_limit" value="512M"`) || !strings.Contains(body, "session.name = &#34;X&#34;") {
		t.Fatal("saved values not shown")
	}

	// Server defaults reach the sites that did not choose.
	e.post("/settings/php/extensions", url.Values{"ext": {"mysqlnd", "mysqli", "ffi"}})
	e.post("/settings/php/ini", url.Values{"upload_max_filesize": {"64M"}})
	if !has("b_ro", "20-ffi.ini") || !has("a_ro", "20-apcu.ini") || !has("b_ro", "zz-1-server.ini") {
		t.Fatal("server defaults not applied")
	}
	if _, body = e.get("/settings"); !strings.Contains(body, `name="upload_max_filesize" value="64M"`) {
		t.Fatal("defaults not shown")
	}
	e.post("/settings/php/extensions", url.Values{"reset": {"1"}})
	if has("b_ro", "20-ffi.ini") {
		t.Fatal("defaults not reset")
	}

	// A client changes only what is allowed, only on their own site.
	if err := m.SetPHPExtensions(1, []string{"mysqlnd", "mysqli", "ffi"}, false, false); err != nil {
		t.Fatal(err)
	}
	if has("a_ro", "20-ffi.ini") || has("a_ro", "20-apcu.ini") {
		t.Fatal("client turned FFI on")
	}
	e.post("/sites/1/php/ini", url.Values{"reset": {"1"}})
	if ini("a_ro") != "" {
		t.Fatal("php.ini not reset")
	}
	if err := m.SetPHPExtensions(3, nil, true, true); err == nil {
		t.Fatal("static site accepted")
	}
	e.post("/sites/2/delete", url.Values{"confirm": {"b.ro"}})
	if _, err := os.Stat(filepath.Join(m.PHPIniDir, "site_b_ro")); !os.IsNotExist(err) {
		t.Fatal("configuration of a deleted site stayed")
	}
}
