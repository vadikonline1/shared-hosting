package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestAssetVersions(t *testing.T) {
	e := newEnv(t)
	_, page := e.get("/login")
	for _, f := range []string{"app.js", "style.css", "icons.svg"} {
		m := regexp.MustCompile(`/static/` + regexp.QuoteMeta(f) + `(\?v=[0-9a-f]{12})`).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("%s without a version", f)
		}
		for q, want := range map[string]string{m[1]: "immutable", "": "no-cache", "?v=old": "no-store"} {
			resp, err := http.Get(e.url + "/static/" + f + q)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Cache-Control"), want) || resp.Header.Get("ETag") == "" {
				t.Errorf("%s%s: %d %v", f, q, resp.StatusCode, resp.Header)
			}
		}
	}
	if regexp.MustCompile(`/static/[a-z0-9-]+\.(js|css|svg)["#]`).MatchString(page) {
		t.Error("asset without a version in the page")
	}
}
