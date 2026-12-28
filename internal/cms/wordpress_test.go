package cms

import (
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchChecksum(t *testing.T) {
	body := []byte("tarball")
	sum := sha1.Sum(body)
	good := hex.EncodeToString(sum[:])
	var hits atomic.Int32
	bad := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.tar.gz":
			hits.Add(1)
			w.Write(body)
		case "/latest.tar.gz.sha1":
			if bad {
				w.Write([]byte(strings.Repeat("0", 40)))
				return
			}
			w.Write([]byte(good))
		}
	}))
	defer srv.Close()
	w := &WordPress{URL: srv.URL + "/latest.tar.gz", CacheDir: t.TempDir(), Client: srv.Client()}
	p, err := w.Fetch(t.Context())
	if err != nil || !strings.HasSuffix(p, ".tar.gz") {
		t.Fatal(p, err)
	}
	if _, err := w.Fetch(t.Context()); err != nil || hits.Load() != 1 {
		t.Fatal("cache not used", err)
	}
	bad = true
	w.CacheDir = t.TempDir()
	if _, err := w.Fetch(t.Context()); err == nil || !strings.Contains(err.Error(), "suma de control") {
		t.Fatal("bad checksum accepted", err)
	}
}

func TestConfigAndHost(t *testing.T) {
	c := Config("blog.ro", "x_wp", "x_wp", `p'a\ss`, "localhost:/run/mysqld/mysqld.sock")
	for _, want := range []string{`define('DB_PASSWORD', 'p\'a\\ss');`, `define('DB_HOST', 'localhost:/run/mysqld/mysqld.sock');`, `define('DISALLOW_FILE_EDIT', true);`, `define('WP_HOME', $hp_scheme . '://blog.ro');`, "wp-settings.php"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Count(c, "_KEY'") != 4 || Config("a.ro", "a", "a", "a", "a") == c {
		t.Error("salts")
	}
	for dsn, want := range map[string]string{
		"hpanel:x@unix(/var/lib/mysql/mysql.sock)/": "localhost:/var/lib/mysql/mysql.sock",
		"hpanel:x@tcp(mariadb:3306)/":               "mariadb:3306",
		"weird":                                     "localhost",
	} {
		if got := DBHost(dsn); got != want {
			t.Errorf("%s: %s", dsn, got)
		}
	}
}

func TestAdminValidate(t *testing.T) {
	ok := Admin{Title: "Blog", User: "ion", Password: "o-parola-lunga", Email: "ion@x.ro"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Admin{
		{Title: "", User: "ion", Password: "o-parola-lunga", Email: "ion@x.ro"},
		{Title: "B", User: "admin", Password: "o-parola-lunga", Email: "ion@x.ro"},
		{Title: "B", User: "i o", Password: "o-parola-lunga", Email: "ion@x.ro"},
		{Title: "B", User: "ion", Password: "scurta", Email: "ion@x.ro"},
		{Title: "B", User: "ion", Password: "o-parola-lunga", Email: "ion"},
	} {
		if a.Validate() == nil {
			t.Errorf("accepted %+v", a)
		}
	}
}

func TestInstall(t *testing.T) {
	var ready atomic.Bool
	var posted atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "blog.ro" || r.URL.Path != "/wp-admin/install.php" {
			http.NotFound(w, r)
			return
		}
		if !ready.Load() {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			r.ParseForm()
			posted.Store(r.Form.Encode())
			w.Write([]byte(`<h1>Success!</h1><a href="../wp-login.php">Log In</a>`))
			return
		}
		w.Write([]byte(`<form action="install.php?step=2" method="post">`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	w := &WordPress{HTTPSAddr: "127.0.0.1:1", HTTPAddr: addr}
	go func() { time.Sleep(4 * time.Second); ready.Store(true) }()
	a := Admin{Title: "Blog", User: "ion", Password: "o-parola-lunga", Email: "ion@x.ro"}
	if err := w.Install(t.Context(), "blog.ro", a, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if f, _ := posted.Load().(string); !strings.Contains(f, "user_name=ion") || !strings.Contains(f, "admin_password2=o-parola-lunga") {
		t.Fatal(f)
	}
	ready.Store(false)
	if err := w.Install(t.Context(), "blog.ro", a, time.Second); err == nil {
		t.Fatal("expected timeout")
	}
}

// With api.wordpress.org reachable, WordPress opens with its language chooser.
func TestInstallLanguageChooser(t *testing.T) {
	var posted atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Query().Get("step") == "2" {
			posted.Store(true)
			w.Write([]byte(`<h1>Success!</h1><a href="../wp-login.php">Log In</a>`))
			return
		}
		w.Write([]byte(`<form id="setup" method="post" action="?step=1"><select name="language"></select></form>`))
	}))
	defer srv.Close()
	w := &WordPress{HTTPSAddr: "127.0.0.1:1", HTTPAddr: strings.TrimPrefix(srv.URL, "http://")}
	a := Admin{Title: "Blog", User: "ion", Password: "o-parola-lunga", Email: "ion@x.ro"}
	if err := w.Install(t.Context(), "blog.ro", a, time.Second); err != nil || !posted.Load() {
		t.Fatal(err, posted.Load())
	}
}
