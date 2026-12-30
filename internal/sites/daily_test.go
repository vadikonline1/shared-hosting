package sites

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

func TestDailyReport(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := &Manager{Store: st}
	now := time.Now()
	got := m.DailyReport(now)
	for _, w := range []string{"Site-uri: 0\n", "Atacuri în 24 h: niciunul", "Backup în 24 h: niciunul"} {
		if !strings.Contains(got, w) {
			t.Errorf("empty server: missing %q in %q", w, got)
		}
	}

	s := &store.Site{Domain: "a.test", Slug: "a_test", Kind: "static"}
	if err := st.CreateSite(s); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-48 * time.Hour)
	for _, a := range []store.SiteAttack{
		{SiteID: s.ID, Started: now.Add(-time.Hour), Last: now, Ended: now, Hits: 40},
		{SiteID: s.ID, Started: now.Add(-time.Hour), Last: now, Hits: 2},
		{SiteID: s.ID, Started: old, Last: old, Ended: old, Hits: 1000},
	} {
		if err := st.SaveAttack(&a); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.BanIP("203.0.113.9", time.Time{}, "x"); err != nil {
		t.Fatal(err)
	}
	got = m.DailyReport(now)
	for _, w := range []string{"Site-uri: 1\n", "Atacuri în 24 h: 2, cu 42 cereri ostile (a.test)", "Adrese blocate acum: 1"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
}
