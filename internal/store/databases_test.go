package store

import (
	"path/filepath"
	"testing"
)

func TestDatabaseHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO sites(id, domain, slug, kind, php_version, created_at) VALUES(1,'a.md','a_md','php','8.5',0)`); err != nil {
		t.Fatal(err)
	}
	d := &Database{SiteID: 1, Name: "a_md_x", User: "a_md_x"}
	if err := s.CreateDatabase(d); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Database(d.ID); err != nil || got.Host != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := s.SetDatabaseHost(d.ID, "blog.a.md"); err != nil {
		t.Fatal(err)
	}
	if l, err := s.Databases(1); err != nil || len(l) != 1 || l[0].Host != "blog.a.md" {
		t.Fatalf("%+v %v", l, err)
	}

	// A panel from before the column: the databases stay, not linked.
	if _, err := s.db.Exec(`ALTER TABLE databases DROP COLUMN host`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.Database(d.ID); err != nil || got.Host != "" || got.Name != "a_md_x" {
		t.Fatalf("%+v %v", got, err)
	}
}
