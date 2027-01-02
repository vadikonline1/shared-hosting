package sites

import "testing"

func TestCopyName(t *testing.T) {
	taken := map[string]bool{"b-copie.txt": true, "b-copie-2.txt": true}
	for _, c := range []struct {
		name string
		dir  bool
		want string
	}{
		{"a.php", false, "a-copie.php"},
		{"b.txt", false, "b-copie-3.txt"},
		{"site.tar.gz", false, "site-copie.tar.gz"},
		{"LICENSE", false, "LICENSE-copie"},
		{".htaccess", false, ".htaccess.copie"},
		{"app-1.0", true, "app-1.0-copie"},
	} {
		if got := copyName(c.name, c.dir, taken); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
