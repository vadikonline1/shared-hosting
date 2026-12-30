package store

import (
	"path/filepath"
	"testing"
	"time"
)

// An update must not lock out who already uses the panel.
func TestAccessMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.CreateAdmin("ana", "x")
	st.CreateAdmin("dan", "x")
	st.CreateAdmin("vechi", "x")
	// Back to how the database was before.
	for _, q := range []string{"DROP TABLE trusted_ips", "DROP TABLE access_codes", "DROP TABLE view_access",
		"ALTER TABLE admins DROP COLUMN ip_seeded", "ALTER TABLE admins DROP COLUMN email_verified", "ALTER TABLE sessions DROP COLUMN elevated_until"} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	add := func(user, ip string, ago time.Duration) {
		st.db.Exec(`INSERT INTO audit(at, username, ip, action) VALUES(?,?,?,'x')`, time.Now().Add(-ago).Unix(), user, ip)
	}
	add("ana", "192.0.2.1", 48*time.Hour)
	add("ana", "2001:db8:1:2:3::9", time.Hour)
	add("sters", "192.0.2.9", time.Hour)
	add("sistem", "", time.Hour)
	add("vechi", "192.0.2.8", 200*24*time.Hour)
	st.Close()
	for i := 0; i < 2; i++ { // the second start changes nothing
		if st, err = Open(path); err != nil {
			t.Fatal(err)
		}
		l, err := st.TrustedIPs(0)
		if err != nil || len(l) != 1 || l[0].UserName != "ana" || l[0].CIDR != "2001:db8:1:2::/64" {
			t.Fatalf("%+v %v", l, err)
		}
		st.Close()
	}
	st, _ = Open(path)
	defer st.Close()
	ana, _ := st.UserByName("ana")
	dan, _ := st.UserByName("dan")
	if ok, _ := st.SeedTrustedIP(ana.ID, "192.0.2.5/32"); ok {
		t.Fatal("ana got a second first address")
	}
	if ok, err := st.SeedTrustedIP(dan.ID, "192.0.2.5/32"); !ok || err != nil {
		t.Fatal("dan's first address", err)
	}
	if ok, _ := st.SeedTrustedIP(dan.ID, "192.0.2.6/32"); ok {
		t.Fatal("twice")
	}
	// Another mailbox has to be proven again.
	st.VerifyEmail(ana.ID, "ana@x.ro")
	if u, _ := st.User(ana.ID); !u.MailOK() {
		t.Fatal("not verified")
	}
	st.SetEmail(ana.ID, "alta@x.ro")
	if u, _ := st.User(ana.ID); u.MailOK() {
		t.Fatal("new address counts as verified")
	}
}
