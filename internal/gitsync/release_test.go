package gitsync

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParseTag(t *testing.T) {
	for name, want := range map[string]string{
		"v1.2.3":             "1.2.3||",
		"1.2":                "1.2.0||",
		"release-1.2.3":      "1.2.3||",
		"v2.0.0-rc.1":        "2.0.0|rc.1|",
		"docker-v1.2.3":      "1.2.3||docker",
		"shared/v1.10.0":     "1.10.0||shared",
		"app-shared-1.2.3":   "1.2.3||app-shared",
		"@org/pkg@1.0.0":     "1.0.0||@org/pkg",
		"pkg@1.0.0":          "1.0.0||pkg",
		"v1.2.3-docker":      "1.2.3||docker",
		"v1.2.3-Docker-rc2":  "1.2.3|rc2|docker",
		"php8.3-v1.2.3":      "1.2.3||php8.3",
		"v1.2.3.4":           "no",
		"latest":             "no",
		"docker-latest":      "no",
		"v1.2.3-docker+meta": "no",
	} {
		v, variant, ok := parseTag(name)
		got := "no"
		if ok {
			got = fmt.Sprintf("%d.%d.%d|%s|%s", v.n[0], v.n[1], v.n[2], v.pre, variant)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

func TestAssetVariant(t *testing.T) {
	v := version{n: [3]int{1, 2, 0}}
	for name, want := range map[string]string{
		"app-shared-v1.2.0.zip":         "app-shared",
		"app-v1.2.0-docker.tar.gz":      "app-docker",
		"app_1.2_shared.tgz":            "app-shared",
		"docker.zip":                    "docker",
		"app-php8.3-v1.2.0.zip":         "app-php8.3",
		"app-shared-hosting-v1.2.0.tar": "app-shared-hosting",
		"v1.2.0.zip":                    "",
	} {
		if got := assetVariant(name, v); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	rc := version{n: [3]int{1, 3, 0}, pre: "rc10"}
	if got := assetVariant("app-v1.3.0-rc10-docker.zip", rc); got != "app-docker" {
		t.Error(got)
	}
	if rc.compare(version{n: [3]int{1, 3, 0}, pre: "rc2"}) <= 0 || rc.compare(v) >= 0 {
		t.Error("pre-release order")
	}
}

// Tags of several components in one repository.
func TestFindTagSeries(t *testing.T) {
	AllowFile = true
	defer func() { AllowFile = false }()
	g := &Git{Home: t.TempDir()}
	repo := func(tags ...string) string {
		d := t.TempDir()
		sh(t, d, "init", "-q", "-b", "main")
		sh(t, d, "commit", "-q", "--allow-empty", "-m", "1")
		for _, n := range tags {
			sh(t, d, "tag", n)
		}
		return "file://" + d
	}
	two := repo("docker-v1.9.0", "docker-v1.10.0", "shared-v1.3.0", "shared-v1.2.0", "shared-v2.0.0-rc1")
	mixed := repo("v1.0.0", "v1.1.0", "v1.2.0-docker", "v1.2.0-shared", "v1.3.0-docker")
	for _, c := range []struct{ url, variant, want string }{
		{two, "docker", "docker-v1.10.0"},
		{two, "shared", "shared-v1.3.0"},
		{two, "", "docker, shared"}, // error names them
		{two, "windows", "Există|docker"},
		{mixed, "", "v1.1.0"}, // never the docker tag
		{mixed, "shared", "v1.2.0-shared"},
		{mixed, "docker", "v1.3.0-docker"},
		{repo("app-v1.0.0", "app-v1.1.0"), "", "app-v1.1.0"},
		{repo("x"), "", "niciun tag"},
		{repo("app-docker-v1.0.0", "web-docker-v1.0.0"), "docker", "mai multe"},
	} {
		f, err := g.Find(t.Context(), &Repo{URL: c.url, Mode: "release", Variant: c.variant})
		if err == nil {
			if f.Ref != "refs/tags/"+c.want {
				t.Errorf("%q: %s, want %s", c.variant, f.Ref, c.want)
			}
		} else if c.want != "Există|docker" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %s", c.variant, err, c.want)
		}
	}
}

const relJSON = `[
 {"tag_name":"v2.0.0","draft":true,"assets":[{"id":90,"name":"app-shared-v2.0.0.zip","state":"uploaded"}]},
 {"tag_name":"v1.9.0","assets":[{"id":9,"name":"app-shared-v1.9.0.zip","state":"uploaded","size":3}]},
 {"tag_name":"v1.11.0","assets":[{"id":11,"name":"app-docker-v1.11.0.zip","state":"uploaded"},{"id":12,"name":"app-shared-v1.11.0.zip","state":"starter"}]},
 {"tag_name":"v1.10.0","assets":[
  {"id":1,"name":"app-docker-v1.10.0.zip","state":"uploaded","size":3},
  {"id":2,"name":"app-shared-v1.10.0.tar.gz","state":"uploaded","size":3},
  {"id":3,"name":"app-shared-v1.10.0.zip","state":"uploaded","size":3},
  {"id":4,"name":"app-shared-v1.10.0.zip.sha256","state":"uploaded","size":3}]},
 {"tag_name":"v1.12.0","prerelease":true,"assets":[{"id":20,"name":"app-shared-v1.12.0.zip","state":"uploaded"}]}
]`

func TestFindAssetGitHub(t *testing.T) {
	var blobAuth string
	g := &Git{Bin: "/bin/false", Home: t.TempDir(), HTTP: rt(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		switch r.URL.Host + r.URL.Path {
		case "api.github.com/repos/o/app/releases":
			if r.Header.Get("Authorization") != "token T0K" {
				w.WriteHeader(404)
				break
			}
			w.WriteString(relJSON)
		case "api.github.com/repos/o/app/releases/assets/3":
			if r.Header.Get("Authorization") != "token T0K" || r.Header.Get("Accept") != "application/octet-stream" {
				w.WriteHeader(404)
				break
			}
			w.Header().Set("Location", "https://blobs.example/x")
			w.WriteHeader(302)
		case "blobs.example/x":
			blobAuth = r.Header.Get("Authorization")
			w.WriteString("zip")
		default:
			t.Errorf("asked %s", r.URL)
			w.WriteHeader(500)
		}
		resp := w.Result()
		resp.Request = r
		return resp, nil
	})}
	r := &Repo{URL: "https://github.com/o/app.git", Mode: "release", Variant: "shared", Token: "T0K"}
	f, err := g.Find(t.Context(), r)
	if err != nil || f.Label() != "refs/tags/v1.10.0 · app-shared-v1.10.0.zip" || len(f.ID) != 64 {
		t.Fatal(f, err)
	}
	dst := filepath.Join(t.TempDir(), "a")
	if err := g.Download(t.Context(), r, f.Asset, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "zip" || blobAuth != "" {
		t.Fatalf("%q, token sent to the storage host: %q", b, blobAuth)
	}
	r.Variant = "docker"
	if f, err = g.Find(t.Context(), r); err != nil || f.Ref != "refs/tags/v1.11.0" {
		t.Fatal(f, err)
	}
	vs, err := g.Variants(t.Context(), r)
	if err != nil || len(vs) != 2 || vs[0].Name != "app-docker" || vs[1] != (Variant{"app-shared", "app-shared-v1.10.0.zip"}) {
		t.Fatal(vs, err)
	}
}

func TestFindAssetGitea(t *testing.T) {
	var s *httptest.Server
	s = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/git/api/v1/repos/o/app/releases" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprintf(w, `[{"tag_name":"v1.0.0","assets":[{"id":1,"name":"evil.zip","browser_download_url":"https://other.example/x.zip"},
		 {"id":2,"name":"shared.zip","browser_download_url":"%s/git/o/app/releases/download/v1.0.0/shared.zip"}]}]`, s.URL)
	}))
	defer s.Close()
	g := &Git{Bin: "/bin/false", HTTP: s.Client().Transport}
	r := &Repo{URL: s.URL + "/git/o/app.git", Mode: "release", Variant: "shared"}
	if f, err := g.Find(t.Context(), r); err != nil || f.Asset.Name != "shared.zip" {
		t.Fatal(f, err)
	}
	r.Variant = "evil"
	if f, err := g.Find(t.Context(), r); err == nil {
		t.Fatal(f)
	}
}
