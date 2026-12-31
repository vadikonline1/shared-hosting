package laravel

import (
	"path/filepath"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/files"
)

func TestSQLiteOf(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"a/config/database.php":      "'default' => env('DB_CONNECTION', 'sqlite'),",
		"b/config/database.php":      "'default' => env('DB_CONNECTION', 'mysql'),",
		"b/database/database.sqlite": "x", "b/data/app.db": "x",
	})
	fm, err := files.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	for _, c := range []struct {
		dir, env string
		want     *SQLite
	}{
		{"a", "", &SQLite{"a/database/database.sqlite", true, false}},
		{"b", "", nil},
		{"b", "DB_CONNECTION=sqlite", &SQLite{"b/database/database.sqlite", false, false}},
		{"a", "DB_CONNECTION=mysql", nil},
		{"a", "DB_CONNECTION=sqlite\nDB_DATABASE=", &SQLite{"a/database/database.sqlite", true, true}},
		{"a", "DB_CONNECTION=sqlite\nDB_DATABASE=laravel", &SQLite{"a/database/database.sqlite", true, true}},
		{"a", `DB_CONNECTION=sqlite` + "\n" + `DB_DATABASE=C:\work\x.sqlite`, &SQLite{"a/database/database.sqlite", true, true}},
		{"b", "DB_CONNECTION=sqlite\nDB_DATABASE=/Users/me/x.sqlite", &SQLite{"b/database/database.sqlite", false, true}},
		{"a", "DB_CONNECTION=sqlite\nDB_DATABASE=../../../x.sqlite", &SQLite{"a/database/database.sqlite", true, true}},
		{"a", "DB_CONNECTION=sqlite\nDB_DATABASE=data/new.sqlite", &SQLite{"a/data/new.sqlite", true, false}},
		{"b", "DB_CONNECTION=sqlite\nDB_DATABASE=data/new.sqlite", &SQLite{"b/database/database.sqlite", false, true}},
		{"b", "DB_CONNECTION=sqlite\nDB_DATABASE=" + filepath.Join(root, "b/data/app.db"), &SQLite{"b/data/app.db", false, false}},
		{"a", "DB_CONNECTION=sqlite\nDB_DATABASE=:memory:", nil},
		{"a", "DB_CONNECTION=sqlite\nDB_URL=sqlite:///x", nil},
	} {
		got := SQLiteOf(fm, root, c.dir, ParseEnv(c.env))
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s %q: %+v, want %+v", c.dir, c.env, got, c.want)
		}
	}
}
