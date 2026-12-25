package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// Bans of an older panel: only the permanent ones were in the firewall.
func TestMigrateBans(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.db")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, _ := sql.Open("sqlite", p)
	for _, q := range []string{`DROP TABLE ip_bans`,
		`CREATE TABLE ip_bans (ip TEXT PRIMARY KEY, until INTEGER NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL)`,
		`INSERT INTO ip_bans VALUES('203.0.113.1', 0, 'x', 1), ('203.0.113.2', 4000000000, 'y', 1)`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	for i := 0; i < 2; i++ { // the second start changes nothing
		if st, err = Open(p); err != nil {
			t.Fatal(err)
		}
		perm, _ := st.IPBanOf("203.0.113.1")
		temp, _ := st.IPBanOf("203.0.113.2")
		if perm == nil || !perm.Firewall || !perm.Permanent() || temp == nil || temp.Firewall {
			t.Fatalf("%+v %+v", perm, temp)
		}
		st.Close()
	}
}

func TestAutoAllowKeepsManual(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	st.SaveAllow(Allow{CIDR: "203.0.113.1", Note: "birou"})
	st.SaveAllow(Allow{CIDR: "203.0.113.1", Note: "auto", Auto: true, Expires: now.Add(time.Hour)})
	if a, _ := st.Allows(now.Add(2 * time.Hour)); len(a) != 1 || a[0].Note != "birou" || !a[0].Expires.IsZero() {
		t.Fatalf("%+v", a)
	}
}
