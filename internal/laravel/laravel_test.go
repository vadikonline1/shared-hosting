package laravel

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/files"
)

func TestAllowsPHP(t *testing.T) {
	for _, c := range []struct {
		con, v string
		want   bool
	}{
		{"^8.2", "8.2", true}, {"^8.2", "8.5", true}, {"^8.2", "8.1", false}, {"^8.3", "8.2", false},
		{"^7.4|^8.0", "8.3", true}, {"^7.4 || ^8.0", "7.3", false}, {"^7.4||^8.0", "8.3", true},
		{">=8.1 <8.5", "8.5", false}, {">=8.1 <8.5", "8.4", true}, {">=8.1,<8.5", "8.0", false},
		{">= 8.1", "8.4", true}, {"~8.1", "8.4", true}, {"~8.1.0", "8.2", false}, {"~8.2.0 || ~8.3.0", "8.3", true},
		{"8.2.*", "8.2", true}, {"8.*", "8.4", true}, {"8.2.*", "8.3", false}, {"<=8.3", "8.3", true}, {"<=8.3", "8.4", false},
		{"", "7.4", true}, {"*", "7.4", true}, {"what", "8.2", true}, {"8.1 - 8.3", "8.2", true}, {"^8.2.5", "8.2", true},
	} {
		if got := AllowsPHP(c.con, c.v); got != c.want {
			t.Errorf("AllowsPHP(%q, %q) = %v", c.con, c.v, got)
		}
	}
}

func TestEnv(t *testing.T) {
	src := "APP_NAME=\"My \\\"App\\\"\" # c\r\nAPP_KEY=\nAPP_DEBUG=true\n\nDB_CONNECTION=sqlite\n# DB_HOST=127.0.0.1\n# DB_DATABASE=laravel\nexport X='a b'\nY=a#b # note\nDB_URL=mysql://a:b@c/d\n"
	e := ParseEnv(src)
	for k, v := range map[string]string{"APP_NAME": `My "App"`, "APP_KEY": "", "X": "a b", "Y": "a#b", "DB_CONNECTION": "sqlite", "DB_HOST": ""} {
		if got := e.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	e.SetDB("site_db", "site_u", `p$a"s\s #1`, "localhost:/run/mysqld/mysqld.sock")
	e = ParseEnv(e.String())
	if d := e.DB(); d != (DB{"mysql", "localhost", "site_db", "site_u", `p$a"s\s #1`}) || e.Get("DB_SOCKET") != "/run/mysqld/mysqld.sock" || e.Get("DB_URL") != "" {
		t.Errorf("DB = %+v\n%s", d, e)
	}
	if strings.Contains(e.String(), "# DB_HOST") || strings.Count(e.String(), "DB_HOST=") != 1 {
		t.Error(e.String())
	}
	e.SetDB("n", "u", "p", "10.0.0.1:3307")
	if e.Get("DB_PORT") != "3307" || e.Get("DB_SOCKET") != "" || e.Get("DB_HOST") != "10.0.0.1" {
		t.Error(e.String())
	}
	e = ParseEnv("CACHE_STORE=redis\nREDIS_HOST=127.0.0.1\nQUEUE_CONNECTION=database\nSESSION_DRIVER=memcached\n")
	if got := e.DropRemoteServices(); !slices.Equal(got, []string{"CACHE_STORE", "SESSION_DRIVER"}) || e.Get("CACHE_STORE") != "file" {
		t.Error(got, e)
	}
	if k := NewKey(); len(k) != 51 || k == NewKey() {
		t.Error(k)
	}
}

func write(t *testing.T, root string, m map[string]string) {
	t.Helper()
	for n, c := range m {
		p := filepath.Join(root, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFind(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"d/app/artisan":       "x",
		"d/app/composer.json": `{"require":{"php":"^8.2","laravel/framework":"^12.0","ext-gd":"*"}}`,
		"d/app/composer.lock": `{"packages":[{"name":"laravel/framework","version":"v12.1.0"}]}`,
		"d/app/.env":          "APP_KEY=base64:x\nAPP_DEBUG=true\nDB_CONNECTION=pgsql\n", "d/app/vite.config.js": "",
		"d/lumen/artisan": "x", "d/lumen/composer.json": `{"require":{"laravel/lumen-framework":"^10"}}`,
		"d/bad name/artisan": "x", "d/bad name/composer.json": `{"require":{"laravel/framework":"^12.0"}}`,
	})
	fm, err := files.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	ps := Find(fm, "d")
	if len(ps) != 1 {
		t.Fatalf("found %d", len(ps))
	}
	p := ps[0]
	if p.WebDir() != "app/public" || p.Version != "12.1.0" || !p.Installed || p.Vendor || !p.Key || !p.Debug || !p.NoAssets {
		t.Errorf("%+v", p)
	}
	if x := p.NeededExts(); !slices.Contains(x, "gd") || !slices.Contains(x, "pdo_pgsql") {
		t.Error(x)
	}
	write(t, root, map[string]string{"d/app/vendor/autoload.php": "", "d/app/vendor/laravel/framework/src/Illuminate/Foundation/Application.php": "class A { const VERSION = '12.3.4'; }"})
	if p := At(fm, "d/app"); p == nil || p.Version != "12.3.4" || !p.Vendor || p.WebDir() != "public" {
		t.Errorf("%+v", p)
	}
	if n := len(FindDeep(fm, ".")); n != 2 {
		t.Errorf("deep found %d", n)
	}
	for d, want := range map[string]bool{"public": true, "app/public": true, "../public": false, "a/b/public": false, "app": false, "-x/public": false, "a b/public": false} {
		if ValidWebDir(d) != want {
			t.Error(d)
		}
	}
}
