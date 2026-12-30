package vulnscan

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestCompare(t *testing.T) {
	for _, l := range [][]string{
		{"1.0-dev", "1.0-alpha1", "1.0-beta.2", "1.0-rc1", "1.0", "1.0.post1", "1.0.1", "1.2", "1.10", "2.0.0"},
		{"15.0.0-canary.1", "15.0.0", "15.0.5"}, {"1.0a1", "1.0b1", "1.0rc1", "1.0"}, {"2.4.6", "2.4.6-p1", "2.4.7"},
	} {
		for i := range l {
			for j := range l {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if got := Compare(l[i], l[j]); got != want {
					t.Errorf("Compare(%s, %s) = %d, want %d", l[i], l[j], got, want)
				}
			}
		}
	}
	if Compare("v1.0", "1.0.0") != 0 || Compare("6.0+build5", "6.0") != 0 {
		t.Error("equal versions differ")
	}
}

func TestScore(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N": 0,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:L": 5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L": 7.7,
	} {
		if got := parseVector(v).score(); got != want {
			t.Errorf("%s = %v, want %v", v, got, want)
		}
	}
	v4 := parseVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
	if !v4.openToAll() || !v4.easy() {
		t.Error("4.0 vector")
	}
}

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func has(l []Component, eco, name, ver string) bool {
	for _, c := range l {
		if c.Eco == eco && c.Name == name && c.Version == ver {
			return true
		}
	}
	return false
}

func TestDetect(t *testing.T) {
	type want struct{ eco, name, ver string }
	for _, c := range []struct {
		name, kind string
		files      map[string]string
		want       []want
		n          int
	}{
		{"wordpress", "php", map[string]string{
			"public_html/a.ro/wp-includes/version.php":                             "<?php\n$wp_version = '6.0.1';\n",
			"public_html/a.ro/wp-content/plugins/Contact-Form-7/helper.php":        "<?php // Version: 1",
			"public_html/a.ro/wp-content/plugins/Contact-Form-7/wp.php":            "<?php\n/*\n * Plugin Name: Contact Form 7\n * Version: 5.3.1\n */",
			"public_html/a.ro/wp-content/plugins/hello.php":                        "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/",
			"public_html/a.ro/wp-content/plugins/index.php":                        "<?php // Silence",
			"public_html/a.ro/wp-content/plugins/x/vendor/composer/installed.json": `{"packages":[{"name":"a/b","version":"1.0"}]}`,
			"public_html/a.ro/wp-content/themes/astra/style.css":                   "/*\nTheme Name: Astra\nVersion: 4.6.8\n*/",
			"public_html/a.ro/package-lock.json":                                   `{"packages":{"node_modules/x":{"version":"1.0.0"}}}`,
			"backup/old/wp-includes/version.php":                                   "$wp_version = '5.0';",
		}, []want{{EcoWP, "wordpress", "6.0.1"}, {EcoPlugin, "contact-form-7", "5.3.1"}, {EcoPlugin, "hello", "1.7.2"}, {EcoTheme, "astra", "4.6.8"}}, 4},
		{"composer", "php", map[string]string{
			"laravel/vendor/composer/installed.json":     `{"packages":[{"name":"laravel/framework","version":"v8.0.0"},{"name":"phpunit/phpunit","version":"9.0.0"},{"name":"a/dev","version":"dev-main"}],"dev-package-names":["phpunit/phpunit"]}`,
			"laravel/composer.lock":                      `{"packages":[{"name":"other/pkg","version":"1.0"}]}`,
			"public_html/vendor/composer/installed.json": `{"packages":[{"name":"phpunit/phpunit","version":"4.8.0"}],"dev-package-names":["phpunit/phpunit"]}`,
			"public_html/x/composer.lock":                `{"packages":[{"name":"c/d","version":"2.0"}],"packages-dev":[{"name":"e/f","version":"1.0"}]}`,
			"public_html/d/core/lib/Drupal.php":          "<?php class Drupal { const VERSION = '10.1.0'; }",
		}, []want{{EcoPHP, "laravel/framework", "v8.0.0"}, {EcoPHP, "phpunit/phpunit", "4.8.0"}, {EcoPHP, "c/d", "2.0"}, {EcoPHP, "drupal/core", "10.1.0"}}, 4},
		{"node", "node", map[string]string{
			"app/package-lock.json":                 `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/next":{"version":"15.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/jest":{"version":"1.0.0","dev":true}}}`,
			"app/node_modules/zz/package.json":      `{}`,
			"app/old/package-lock.json":             `{"lockfileVersion":1,"dependencies":{"q":{"version":"1.1.1","dependencies":{"r":{"version":"2.2.2"}}}}}`,
			"app/y/yarn.lock":                       "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n\nlodash@^4:\n  version \"4.17.10\"\n",
			"app/p/pnpm-lock.yaml":                  "lockfileVersion: '9.0'\n\npackages:\n\n  '@v/w@1.2.3':\n    resolution: {}\n\n  /old/3.0.0:\n    x: 1\n\nsnapshots:\n\n  zzz@9.9.9:\n    y: 1\n",
			"app/i/node_modules/.package-lock.json": `{"packages":{"node_modules/inst":{"version":"5.0.0"}}}`,
		}, []want{{EcoNPM, "next", "15.0.0"}, {EcoNPM, "@s/b", "2.0.0"}, {EcoNPM, "q", "1.1.1"}, {EcoNPM, "r", "2.2.2"}, {EcoNPM, "@babel/core", "7.2.0"},
			{EcoNPM, "lodash", "4.17.10"}, {EcoNPM, "@v/w", "1.2.3"}, {EcoNPM, "old", "3.0.0"}, {EcoNPM, "inst", "5.0.0"}}, 9},
		{"python", "python", map[string]string{
			"app/requirements.txt": "Django==4.2.1 ; python_version>'3'\nflask>=2\n# x==1\nPillow [x] == 9.0.0\n",
			"venv/lib/python3.14/site-packages/django-3.2.0.dist-info/METADATA": "",
			"venv/lib/python3.14/site-packages/Jinja2-3.0.0.dist-info/METADATA": "",
		}, []want{{EcoPyPI, "django", "4.2.1"}, {EcoPyPI, "pillow", "9.0.0"}, {EcoPyPI, "jinja2", "3.0.0"}}, 3},
		{"rust", "rust", map[string]string{
			"app/Cargo.lock": "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"hyper\"\nversion = \"0.14.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
		}, []want{{EcoCrates, "hyper", "0.14.0"}}, 1},
	} {
		dir := t.TempDir()
		write(t, dir, c.files)
		got, bad, errs := Detect(t.Context(), dir, c.kind)
		if len(got) != c.n || len(bad)+len(errs) > 0 {
			t.Errorf("%s: %d components, unreadable %v, errs %v: %+v", c.name, len(got), bad, errs, got)
		}
		for _, w := range c.want {
			if !has(got, w.eco, w.name, w.ver) {
				t.Errorf("%s: %v missing from %+v", c.name, w, got)
			}
		}
	}
}

// A site's owner controls these files: nothing outside may be read through
// them and nothing may block the scan.
func TestDetectHostile(t *testing.T) {
	out, dir := t.TempDir(), t.TempDir()
	write(t, out, map[string]string{"version.php": "$wp_version = '1.2.3';", "composer.lock": `{"packages":[{"name":"s/s","version":"1.0"}]}`})
	write(t, dir, map[string]string{"public_html/wp-includes/x": "", "public_html/bad/composer.lock": "{"})
	os.Symlink(filepath.Join(out, "version.php"), filepath.Join(dir, "public_html/wp-includes/version.php"))
	os.Symlink(out, filepath.Join(dir, "public_html/link"))
	if err := syscall.Mkfifo(filepath.Join(dir, "public_html/composer.lock"), 0o644); err != nil {
		t.Skip(err)
	}
	got, bad, _ := Detect(t.Context(), dir, "php")
	if len(got) != 0 {
		t.Errorf("read outside the site: %+v", got)
	}
	if len(bad) != 1 || !strings.HasSuffix(bad[0], "bad/composer.lock") {
		t.Errorf("unreadable = %v", bad)
	}
}

func TestCheck(t *testing.T) {
	fail := false
	mux := http.NewServeMux()
	send := func(p, body string) {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) })
	}
	send("GET /plugin/filer/", `{"error":0,"data":{"link":"https://wordpress.org/plugins/filer/","closed":0,"vulnerability":[
	 {"name":"Filer < 6.9","operator":{"min_version":null,"min_operator":null,"max_version":"6.9","max_operator":"lt"},"source":[{"id":"CVE-2020-1","name":"CVE-2020-1","link":"https://c/1"},{"id":"zz","name":"Filer &lt; 6.9 - <b>RCE</b>","link":"https://z"}],
	  "impact":{"cvss3":{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","score":"9.8"},"kev":false}},
	 {"name":"Filer < 3","operator":{"min_version":null,"min_operator":null,"max_version":"3.0","max_operator":"lt"},"source":[{"id":"CVE-2019-1","name":"x","link":""}],"impact":[]},
	 {"name":"Filer <= 7","operator":{"min_version":"5","min_operator":"ge","max_version":"7.0","max_operator":"le"},"source":[{"id":"CVE-2021-2","name":"x","link":"javascript:x"}],"impact":[]}]}}`)
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		var q struct {
			Queries []struct {
				Package struct{ Name string }
				Version string
				Token   string `json:"page_token"`
			}
		}
		json.NewDecoder(r.Body).Decode(&q)
		var out []string
		for _, x := range q.Queries {
			switch {
			case x.Package.Name == "next" && x.Version != "15.0.0":
				out = append(out, `{}`)
			case x.Package.Name == "lines" && Compare(x.Version, "2.0.1") < 0:
				out = append(out, `{"vulns":[{"id":"GHSA-3"}]}`)
			case x.Package.Name == "next" && x.Token == "":
				out = append(out, `{"vulns":[{"id":"GHSA-1"}],"next_page_token":"p2"}`)
			case x.Package.Name == "next":
				out = append(out, `{"vulns":[{"id":"PY-1"},{"id":"GONE"}]}`)
			case x.Package.Name == "minimist":
				out = append(out, `{"vulns":[{"id":"GHSA-2"}]}`)
			default:
				out = append(out, `{}`)
			}
		}
		w.Write([]byte(`{"results":[` + strings.Join(out, ",") + `]}`))
	})
	all := `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],"database_specific":{"severity":"CRITICAL"}`
	send("GET /v1/vulns/GHSA-1", `{"id":"GHSA-1","summary":"RCE","aliases":["CVE-2025-1"],`+all+`,"affected":[
	 {"package":{"name":"next","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"14.3.0-canary.77"},{"fixed":"15.0.5"}]}]},
	 {"package":{"name":"next","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"15.1.0"},{"fixed":"15.1.9"}]}]}]}`)
	send("GET /v1/vulns/PY-1", `{"id":"PY-1","aliases":["CVE-2025-1"],"details":"same"}`)
	// This one names its CVE only in a link, and is fixed in two lines.
	send("GET /v1/vulns/GHSA-3", `{"id":"GHSA-3","summary":"x","references":[{"type":"ADVISORY","url":"https://nvd.nist.gov/vuln/detail/CVE-2025-1"}],`+all+`,"affected":[
	 {"package":{"name":"lines","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.5"},{"introduced":"2.0.0"},{"fixed":"2.0.1"},{"introduced":"3.0.0"},{"fixed":"3.0.1"}]}]}]}`)
	send("GET /v1/vulns/GONE", `{"id":"GONE","withdrawn":"2025-01-01T00:00:00Z"}`)
	send("GET /v1/vulns/GHSA-2", `{"id":"GHSA-2","aliases":["CVE-2021-44906"],`+all+`}`)
	send("GET /kev", `{"vulnerabilities":[{"cveID":"CVE-2025-1"}]}`)
	send("GET /api/php.json", `[{"cycle":"8.6","eol":"2999-12-31"},{"cycle":"7.4","eol":"2022-11-28"},{"cycle":"5.0","eol":true}]`)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	src := Sources{OSV: ts.URL, WPVuln: ts.URL, WPOrg: ts.URL, KEV: ts.URL + "/kev", EOL: ts.URL}
	comps := []Component{
		{Eco: EcoPlugin, Name: "filer", Title: "Filer", Version: "6.0", App: true}, {Eco: EcoNPM, Name: "ok", Title: "ok", Version: "1.0.0"},
		{Eco: EcoNPM, Name: "next", Title: "next", Version: "15.0.0"}, {Eco: EcoNPM, Name: "minimist", Title: "minimist", Version: "1.0.0"},
		{Eco: EcoNPM, Name: "lines", Title: "lines", Version: "1.0.0"},
		{Eco: EcoRuntime, Name: "php", Title: "PHP", Version: "7.4"}, {Eco: EcoRuntime, Name: "php", Title: "PHP", Version: "8.6"},
	}
	r, un := NewSession(t.Context(), src).Check(t.Context(), comps)
	if len(r.Errors) > 0 || len(un) > 0 || len(r.Findings) != 5 {
		t.Fatalf("errors %v unchecked %v findings %+v", r.Errors, un, r.Findings)
	}
	by := map[string]Finding{}
	for _, f := range r.Findings {
		by[f.Name] = f
	}
	f := by["filer"]
	if len(f.Vulns) != 2 || f.Target != "6.9" || !f.NoFix || f.Severity() != Critical || !f.Vulns[0].Takeover || f.Vulns[0].ID != "CVE-2020-1" ||
		f.Vulns[0].Title != "Filer < 6.9 - RCE" || f.Vulns[1].URL != "" || !strings.HasSuffix(f.Download, "/plugin/filer.zip") {
		t.Errorf("plugin: %+v", f)
	}
	if f := by["next"]; len(f.Vulns) != 1 || f.Target != "15.0.5" || !f.Vulns[0].Exploited || !f.Vulns[0].Takeover {
		t.Errorf("attacked library: %+v", f)
	}
	// As bad on paper, but a library nobody attacks must not stop a site.
	if f := by["minimist"]; f.Severity() != Critical || f.Vulns[0].Takeover || !f.NoFix {
		t.Errorf("library: %+v", f)
	}
	if f := by["lines"]; f.Target != "2.0.1" || f.Vulns[0].ID != "CVE-2025-1" || !f.Vulns[0].Takeover {
		t.Errorf("lowest clean version: %+v", f)
	}
	if f := by["php"]; f.Version != "7.4" || f.Severity() != Medium {
		t.Errorf("end of life: %+v", f)
	}
	fail = true
	r, un = NewSession(t.Context(), src).Check(t.Context(), comps)
	if len(r.Errors) != 1 || len(un) != 4 || len(r.Findings) != 2 {
		t.Errorf("OSV down: errors %v unchecked %v findings %d", r.Errors, un, len(r.Findings))
	}
}
