package web

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/siteusers"
)

// fakeRoot plays hpanel-siteusers: it creates or removes the directory of
// each request (without Linux users).
func fakeRoot(ctx context.Context, spool, root string, seen *[]siteusers.Request) {
	var results []siteusers.Result
	for ctx.Err() == nil {
		ents, _ := os.ReadDir(spool)
		for _, e := range ents {
			p := filepath.Join(spool, e.Name())
			b, _ := os.ReadFile(p)
			os.Remove(p)
			var r siteusers.Request
			if json.Unmarshal(b, &r) != nil || r.Validate() != nil {
				continue
			}
			*seen = append(*seen, r)
			if r.Op == "create" {
				os.MkdirAll(filepath.Join(root, r.Domain), 0o750)
			} else {
				os.RemoveAll(filepath.Join(root, r.Domain))
			}
			results = append(results, siteusers.Result{Time: time.Now(), Op: r.Op, Domain: r.Domain})
			rb, _ := json.Marshal(results)
			tmp := filepath.Join(filepath.Dir(spool), "r.tmp")
			os.WriteFile(tmp, rb, 0o600)
			os.Rename(tmp, filepath.Join(filepath.Dir(spool), "r.json"))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSiteUsers(t *testing.T) {
	e := newEnv(t)
	e.login()
	spool := filepath.Join(t.TempDir(), "siteusers")
	os.MkdirAll(spool, 0o700)
	e.srv.Sites.SiteUsers = &siteusers.Client{Spool: spool, Result: filepath.Join(filepath.Dir(spool), "r.json"), Root: e.root, Wait: 5 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var seen []siteusers.Request
	go fakeRoot(ctx, spool, e.root, &seen)

	if _, body := e.post("/sites", url_("domain", "user.ro", "kind", "php")); !strings.Contains(body, "Site creat: user.ro") {
		t.Fatalf("create: %s", body)
	}
	if len(seen) != 1 || seen[0].Op != "create" || seen[0].Slug != "user_ro" {
		t.Fatalf("requests %+v", seen)
	}
	if _, err := os.Stat(filepath.Join(e.root, "user.ro", "public_html", "user.ro", "index.html")); err != nil {
		t.Fatal(err)
	}
	vh, _ := os.ReadFile(filepath.Join(e.conf, "vhosts", "site_user_ro.conf"))
	if !strings.Contains(string(vh), "extUser                 hp_user_ro") || !strings.Contains(string(vh), "extGroup                hp_user_ro") {
		t.Fatalf("vhost:\n%s", vh)
	}
	e.post("/sites/1/cron", url_("schedule", "*/5 * * * *", "command", "php cron.php"))
	jobs, _ := os.ReadFile(e.cronFile)
	if !strings.Contains(string(jobs), `"user": "hp_user_ro"`) {
		t.Fatalf("cron: %s", jobs)
	}

	e.post("/sites/1/delete", url_("confirm", "user.ro"))
	if len(seen) != 2 || seen[1].Op != "delete" {
		t.Fatalf("requests %+v", seen)
	}
	if _, err := os.Stat(filepath.Join(e.root, "user.ro")); !os.IsNotExist(err) {
		t.Fatal("site dir kept")
	}
}

func url_(kv ...string) map[string][]string {
	v := map[string][]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		v[kv[i]] = append(v[kv[i]], kv[i+1])
	}
	return v
}
