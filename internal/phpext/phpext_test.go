package phpext

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakePHP is an lsphp directory whose "php" answers the probes like PHP
// does: an extension loads when its .so exists and what it needs is loaded.
func fakePHP(t *testing.T) (lsphp, scan string) {
	t.Helper()
	d := t.TempDir()
	scan, so := filepath.Join(d, "php.d"), filepath.Join(d, "ext")
	for _, p := range []string{filepath.Join(d, "bin"), scan, so} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"mysqlnd", "mysqli", "igbinary", "redis", "apcu", "ffi", "ioncube_loader", "broken"} {
		w(filepath.Join(so, n+".so"), "")
	}
	w(filepath.Join(scan, "10-opcache.ini"), "opcache.enable=1\n")
	w(filepath.Join(scan, "20-mysqlnd.ini"), "extension=mysqlnd.so\n")
	w(filepath.Join(scan, "30-mysqli.ini"), "; comment\nextension=mysqli.so\n")
	w(filepath.Join(scan, "40-igbinary.ini"), "extension=igbinary.so\n;extension=x\nigbinary.compact_strings=On\n")
	w(filepath.Join(scan, "50-redis.ini"), "extension = redis.so\n")
	w(filepath.Join(scan, "40-apcu.ini"), "extension = apcu.so\n")
	w(filepath.Join(scan, "01-ioncube_loader.ini"), "zend_extension = "+so+"/ioncube_loader.so\n")
	w(filepath.Join(scan, "90-gone.ini"), "extension=gone.so\n")
	w(filepath.Join(d, "bin", "php"), `#!/bin/sh
if [ "$1" = -n ]; then
  printf '\n@@b\tCore\n@@b\tZend%%20OPcache\n@@d\t`+so+`\n@@s\t`+scan+`\n@@z\t\n'; exit 0
fi
dir="${PHP_INI_SCAN_DIR:-`+scan+`}"
echo "Warning: noise @@e"
printf '@@e\tCore\t8.5.1\t\n@@e\tZend%%20OPcache\t8.5.1\t\n@@i\tmemory_limit\t128M\n@@i\terror_reporting\t1\n@@i\tdisplay_errors\t\n@@i\tsession.gc_maxlifetime\t1440\n'
has() { grep -qhE "^(zend_)?extension *= *(.*/)?$1(_loader)?\.so" "$dir"/*.ini; }
has mysqlnd && printf '@@e\tmysqlnd\tmysqlnd%%208.5.1\tstandard\n'
has mysqlnd && has mysqli && printf '@@e\tmysqli\t8.5.1\tspl,mysqlnd\n'
has igbinary && printf '@@e\tigbinary\t3.2\t\n'
has igbinary && has redis && printf '@@e\tredis\t6.3\tigbinary,session\n'
has apcu && printf '@@e\tapcu\t5.1\t\n'
has ioncube && printf '@@e\tionCube%%20Loader\t15.5\t\n'
printf '@@z\t\n'
`)
	return filepath.Join(d, "bin", "lsphp"), scan
}

func keys(on map[string]bool) string {
	d := Delta{}
	for k, v := range on {
		if v {
			d[k] = true
		}
	}
	return d.String()
}

func TestDiscoverAndChoose(t *testing.T) {
	lsphp, scan := fakePHP(t)
	p, err := Discover(lsphp)
	if err != nil {
		t.Fatal(err)
	}
	if e := p.Ext("mysqlnd"); e == nil || e.Version != "8.5.1" {
		t.Fatalf("mysqlnd: %+v", e)
	}
	if p.Ext("opcache") != nil || p.Ext("gone") != nil || p.Ext("broken") == nil || p.Ext("ioncube").Name != "ionCube Loader" {
		t.Fatalf("exts: %+v", p.Exts)
	}
	// Optional ones and those without a package file start off.
	def := p.Enabled()
	if got := keys(def); got != "+igbinary,+mysqli,+mysqlnd,+redis" {
		t.Fatalf("defaults: %s", got)
	}
	// A server delta, a site delta over it, and what they need.
	if got := keys(p.Enabled(ParseDelta("-redis,-igbinary,+apcu"), ParseDelta("+redis,-apcu"))); got != "+igbinary,+mysqli,+mysqlnd,+redis" {
		t.Fatalf("deltas: %s", got)
	}

	if _, err := p.Change(map[string]bool{"mysqli": true, "redis": true, "mysqlnd": true}, def, nil); err == nil || !strings.Contains(err.Error(), "igbinary") {
		t.Fatalf("igbinary left out while redis needs it: %v", err)
	}
	d, err := p.Change(map[string]bool{"mysqli": true, "mysqlnd": true, "apcu": true, "nosuch": true}, def, ParseDelta("+tidy,-igbinary"))
	if err != nil || d.String() != "+apcu,-igbinary,-redis,+tidy" {
		t.Fatalf("change: %s %v", d, err)
	}
	// Turning on adds the needed one by itself.
	small := map[string]bool{"mysqli": true, "mysqlnd": true}
	if d, err = p.Change(map[string]bool{"mysqli": true, "mysqlnd": true, "redis": true}, small, nil, ParseDelta("-redis,-igbinary")); err != nil || d.String() != "+igbinary,+redis" {
		t.Fatalf("change: %s %v", d, err)
	}

	if err := p.Test(def); err != nil {
		t.Fatal(err)
	}
	if err := p.Test(map[string]bool{"redis": true}); err == nil || !strings.Contains(err.Error(), "redis") {
		t.Fatalf("redis without igbinary passed: %v", err)
	}

	root := t.TempDir()
	d1, err := p.Write(root, "hp_a", p.Enabled(ParseDelta("+ioncube")), Values{"memory_limit": "256M"}, Values{"memory_limit": "512M"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	es, _ := os.ReadDir(d1.Path)
	for _, e := range es {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, " "); got != "01-ioncube_loader.ini 10-opcache.ini 20-mysqlnd.ini 30-mysqli.ini 40-igbinary.ini 50-redis.ini zz-1-server.ini zz-2-site.ini" {
		t.Fatalf("files: %s", got)
	}
	if again, _ := p.Write(root, "hp_a", p.Enabled(ParseDelta("+ioncube")), Values{"memory_limit": "256M"}, Values{"memory_limit": "512M"}); again != d1 {
		t.Fatal("same content, another hash")
	}
	d2, _ := p.Write(root, "hp_a", p.Enabled(), nil, nil)
	if d2.Hash == d1.Hash {
		t.Fatal("hash did not change")
	}
	if _, err := os.Stat(filepath.Join(d2.Path, siteFile)); !os.IsNotExist(err) {
		t.Fatal("old values stayed")
	}
	if err := Prune(root, map[string]bool{"hp_b": true}); err != nil {
		t.Fatal(err)
	}
	if es, _ := os.ReadDir(root); len(es) != 0 {
		t.Fatal("not pruned")
	}

	// A package removed later is noticed.
	os.Remove(filepath.Join(scan, "40-apcu.ini"))
	if p, _ = Discover(lsphp); p.Ext("apcu").file != "60-apcu.ini" {
		t.Fatal("stale answer")
	}
}

func TestParseINI(t *testing.T) {
	v, err := ParseINI("; c\r\n[PHP]\nmemory_limit = 256M ; more\nerror_reporting = E_ALL & ~E_DEPRECATED\ndisplay_errors=1\nerror_prepend_string = \"<b>a; b</b>\"\nmemory_limit=300M\n")
	if err != nil {
		t.Fatal(err)
	}
	want := "display_errors = On\nerror_prepend_string = \"<b>a; b</b>\"\nerror_reporting = E_ALL & ~E_DEPRECATED\nmemory_limit = \"300M\"\n"
	if v.INI() != want {
		t.Fatalf("got\n%s", v.INI())
	}
	if again, err := ParseINI(v.INI()); err != nil || again.INI() != want {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{
		"extension=evil.so", "zend_extension = /tmp/x.so", "open_basedir=/", "Open_Basedir = /", "disable_functions=", "sendmail_path=/bin/sh",
		"opcache.preload=/x.php", "ffi.enable=1", "mail.log=/x", "session.save_path=/tmp", "imap.enable_insecure_rsh=1",
		"nonsense", "a b = c", "[PATH=/x]", "x = \"a", "x = a\"b", "x = \"a\" b", "x = ${HOME}", "x = a\\", "x = a\x01b",
		"memory_limit = lots", "error_reporting = E_ALL & (", "error_reporting = 1; \n error_reporting = foo", "max_execution_time=1h",
	} {
		if v, err := ParseINI(bad); err == nil {
			t.Errorf("accepted %q: %v", bad, v)
		}
	}
}

func TestPaths(t *testing.T) {
	for p, want := range map[string]bool{
		"/srv/hpanel-php/hp_a_ro/conf.d": true, "/srv/hpanel-php/../x/conf.d": false, "/tmp/conf.d": false, "": false,
		"/srv/hpanel-php/a/conf.d:/tmp": false,
	} {
		if ScanDirOK(p) != want {
			t.Errorf("%q", p)
		}
	}
}

// TestRealPHP checks an installed PHP: HPANEL_LSPHP=/usr/local/lsws/lsphp85/bin/lsphp.
func TestRealPHP(t *testing.T) {
	bin := os.Getenv("HPANEL_LSPHP")
	if bin == "" {
		t.Skip("HPANEL_LSPHP not set")
	}
	p, err := Discover(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range p.Exts {
		t.Logf("%-12s %-16s %-10s builtin=%v default=%v needs=%v file=%s", e.Key, e.Name, e.Version, e.Builtin, e.Default, e.Requires, e.file)
	}
	t.Logf("max_execution_time=%s max_input_time=%s display_errors=%s", p.INI["max_execution_time"], p.INI["max_input_time"], p.INI["display_errors"])
	def := p.Enabled()
	if err := p.Test(def); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	// Each extension alone, with only what it says it needs.
	for _, e := range p.Exts {
		if !e.Builtin {
			on := map[string]bool{e.Key: true}
			p.close(on)
			if err := p.Test(on); err != nil {
				t.Errorf("%s: %v", e.Key, err)
			}
		}
	}
	if u := p.Unknown(Values{"memory_limit": "1", "opcache.enable": "1", "date.timezone": "UTC", "nosuch": "1"}); len(u) != 1 {
		t.Errorf("unknown: %v", u)
	}
}
