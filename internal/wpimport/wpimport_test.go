package wpimport

import (
	"os/exec"
	"strings"
	"testing"
)

const sampleConfig = `<?php
/** The name of the database: define('DB_NAME', 'in_comment'); */
define( 'DB_NAME', 'shop_' ); // define('DB_NAME', 'x');
# define('DB_USER', 'x');
define("DB_USER", "shop_");
define( 'DB_PASSWORD', 'a\'b;)(\\' );
if ( ! defined( 'DB_HOST' ) ) { define( 'DB_HOST', getenv('H') ?: 'localhost' ); }
define( 'AUTH_KEY', 'keep//this#one' );
$table_prefix = 'wpx_';
define( 'WP_SITEURL', 'http://old.md' );
define( 'WP_DEBUG', false );
if ( ! defined( 'ABSPATH' ) ) { define( 'ABSPATH', __DIR__ . '/' ); }
`

func TestRewriteConfig(t *testing.T) {
	c, err := ReadConfig(sampleConfig)
	if err != nil || c.DBName != "shop_" || c.Prefix != "wpx_" || c.Multisite {
		t.Fatalf("%+v %v", c, err)
	}
	pass := `p'\a$1`
	out, err := Rewrite(sampleConfig, Settings{DBName: "new_wp", DBUser: "new_u", DBPassword: pass, DBHost: "localhost:/run/x.sock", Domain: "new.md"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Credentials(out)
	if err != nil || got.DBName != "new_wp" || got.DBUser != "new_u" || got.DBPassword != pass || got.DBHost != "localhost:/run/x.sock" {
		t.Fatalf("%+v %v\n%s", got, err, out)
	}
	for _, want := range []string{"define('DB_NAME', 'in_comment')", "'keep//this#one'", "$table_prefix = 'wpx_'", "define('FS_METHOD', 'direct')", "define('WP_HOME', "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, "old.md") || strings.Contains(out, "getenv") {
		t.Errorf("old values left:\n%s", out)
	}
	if php, err := exec.LookPath("php"); err == nil {
		cmd := exec.Command(php, "-r", `$_SERVER['HTTPS']='on'; eval('?>'.stream_get_contents(STDIN)); echo DB_NAME,'|',DB_PASSWORD,'|',WP_HOME,'|',WP_SITEURL;`)
		cmd.Stdin = strings.NewReader(strings.Replace(out, "__DIR__", "''", 1))
		b, err := cmd.CombinedOutput()
		if err != nil || string(b) != "new_wp|"+pass+"|https://new.md|https://new.md" {
			t.Errorf("php: %v %s", err, b)
		}
	}
	if _, err := ReadConfig("<?php require 'other.php';"); err == nil {
		t.Error("a config without a prefix was accepted")
	}
	if c, _ := ReadConfig("<?php define('MULTISITE', true); $table_prefix='wp_';"); !c.Multisite {
		t.Error("multisite not seen")
	}
}

func TestReplacer(t *testing.T) {
	r := NewReplacer("old.md", "test.new.ro", "/var/www/u/data/www/old.md", "/home/new/public_html")
	for in, want := range map[string]string{
		"http://old.md/a https://www.old.md":    "http://test.new.ro/a https://test.new.ro",
		`{"u":"https:\/\/old.md\/x"}`:           `{"u":"https:\/\/test.new.ro\/x"}`,
		"u=http%3A%2F%2Fold.md%2Fx":             "u=http%3A%2F%2Ftest.new.ro%2Fx",
		"me@old.md, http://old.md.org, old.md":  "me@old.md, http://old.md.org, old.md",
		"http://sub.old.md, http://old.md.":     "http://sub.old.md, http://test.new.ro.",
		"/var/www/u/data/www/old.md/wp-content": "/home/new/public_html/wp-content",
		"/var/www/u/data/www/old.md-2/x":        "/var/www/u/data/www/old.md-2/x",
		// A wrong length: PHP cannot read it either, so it is only text.
		`a:2:{i:0;s:14:"http://old.md/";s:1:"ț";N;}`:                    `a:2:{i:0;s:14:"http://test.new.ro/";s:1:"ț";N;}`,
		`a:2:{s:1:"u";s:14:"http://old.md/";s:2:"ț";b:1;}`:              `a:2:{s:1:"u";s:19:"http://test.new.ro/";s:2:"ț";b:1;}`,
		`O:8:"stdClass":1:{s:1:"u";s:21:"s:13:"http://old.md";` + `";}`: `O:8:"stdClass":1:{s:1:"u";s:26:"s:18:"http://test.new.ro";` + `";}`,
	} {
		if got := r.Text(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	if NewReplacer("a.md", "a.md", "", "/x").Active() {
		t.Error("same address, nothing to do")
	}
	// The new address contains the old one: replaced once.
	if got := NewReplacer("old.md", "test.old.md", "", "").Text("//old.md//old.md"); got != "//test.old.md//test.old.md" {
		t.Errorf("%s", got)
	}
}

func TestAddress(t *testing.T) {
	if h, p, err := Address("https://Old.md/blog/"); h != "old.md" || p != "blog" || err != nil {
		t.Error(h, p, err)
	}
	if _, _, err := Address("nothing"); err == nil {
		t.Error("accepted")
	}
}
