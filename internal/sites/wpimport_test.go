package sites

import (
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/wpimport"
)

func TestMatchDump(t *testing.T) {
	archives := []string{"backup/utilitati.md.tar.gz", "backup/shop.md.tar.gz", "backup/shop.zip", "tmp/solo.md.tgz"}
	dumps := []string{"backup/utilitati_md.sql.gz", "tmp/shop.sql", "backup/shop_md.sql.gz", "backup/other.sql"}
	for a, want := range map[string]string{
		"backup/utilitati.md.tar.gz": "backup/utilitati_md.sql.gz",
		"backup/shop.md.tar.gz":      "backup/shop_md.sql.gz",
		"backup/shop.zip":            "tmp/shop.sql",
		"tmp/solo.md.tgz":            "",
	} {
		if got := matchDump(a, archives, dumps); got != want {
			t.Errorf("%s: %q, want %q", a, got, want)
		}
	}
	// FastPanel cuts names: the start of the domain is enough, the longest wins.
	if got := matchDump("backup/my-shop.md.tar.gz", nil, []string{"backup/my.sql", "backup/my_shop_.sql.gz"}); got != "backup/my_shop_.sql.gz" {
		t.Errorf("%q", got)
	}
	if got := matchDump("backup/myshop.md.tar.gz", nil, []string{"backup/my.sql"}); got != "" {
		t.Errorf("%q", got)
	}
	// shop.sql belongs to shop.zip, not to shop.md.
	if got := matchDump("backup/shop.md.tar.gz", archives, []string{"backup/shop.sql"}); got != "" {
		t.Errorf("%q", got)
	}
}

func TestPickWordPress(t *testing.T) {
	a, b := wpFound{dir: "a", cfg: wpimport.Config{DBName: "a_"}}, wpFound{dir: "b", cfg: wpimport.Config{DBName: "b_"}}
	if f, err := pickWordPress([]wpFound{a, b}, "b_"); err != nil || f.dir != "b" {
		t.Error(f, err)
	}
	if _, err := pickWordPress([]wpFound{a, b}, ""); err == nil {
		t.Error("ambiguous archive accepted")
	}
	if got := oldRoot("var/www/u/data/www/x.md"); got != "/var/www/u/data/www/x.md" {
		t.Error(got)
	}
	if oldRoot("x.md") != "" || oldRoot("") != "" {
		t.Error("relative archive taken as absolute")
	}
}
