package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPerSitePHP(t *testing.T) {
	e := newEnv(t)
	lsws := t.TempDir()
	for _, v := range []string{"84", "85", "74"} {
		os.MkdirAll(filepath.Join(lsws, "lsphp"+v, "bin"), 0o755)
		os.WriteFile(filepath.Join(lsws, "lsphp"+v, "bin", "lsphp"), nil, 0o755)
	}
	e.srv.Sites.LSWSDir = lsws
	e.login()
	e.post("/sites", url.Values{"domain": {"vechi.ro"}, "kind": {"php"}})
	e.post("/sites/1/cron", url.Values{"schedule": {"*/5 * * * *"}, "command": {"php cron.php"}})

	_, body := e.get("/sites/1")
	if !strings.Contains(body, `<option value="8.5" selected>`) || !strings.Contains(body, `value="7.4"`) {
		t.Fatal("versions not offered")
	}
	vhost := func() string {
		b, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_vechi_ro.conf"))
		return string(b)
	}
	if strings.Contains(vhost(), "lsphp84") || strings.Contains(vhost(), "disable_functions") {
		t.Fatal("default site should use the server PHP")
	}

	_, body = e.post("/sites/1/php", url.Values{"php_version": {"8.4"}, "hardened": {"1"}})
	if !strings.Contains(body, "Setările PHP au fost salvate") {
		t.Fatalf("set php: %s", body)
	}
	v := vhost()
	if !strings.Contains(v, filepath.Join(lsws, "lsphp84", "bin", "lsphp")) || !strings.Contains(v, `php_admin_value disable_functions "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,dl"`) {
		t.Fatalf("vhost:\n%s", v)
	}
	if b, _ := os.ReadFile(e.cronFile); !strings.Contains(string(b), `"php_dir": "`+filepath.Join(lsws, "lsphp84", "bin")+`"`) {
		t.Fatalf("cron php dir: %s", b)
	}

	// Refused: a version that is not installed, injection in disable_functions.
	for _, bad := range []url.Values{
		{"php_version": {"9.9"}},
		{"php_version": {"8.4"}, "disable_functions": {`exec" \n php_admin_value open_basedir "/`}},
	} {
		if _, body := e.post("/sites/1/php", bad); strings.Contains(body, "Setările PHP au fost salvate") {
			t.Fatalf("accepted %v", bad)
		}
	}
	if !strings.Contains(vhost(), "lsphp84") {
		t.Fatal("bad input changed the vhost")
	}
	// Custom list, normalised; back to the default PHP.
	e.post("/sites/1/php", url.Values{"php_version": {"8.5"}, "disable_functions": {"Exec, system\nexec"}})
	v = vhost()
	if strings.Contains(v, "lsphp84") || !strings.Contains(v, `disable_functions "exec,system"`) {
		t.Fatalf("vhost:\n%s", v)
	}
}
