package sites

import "testing"

func TestLastLine(t *testing.T) {
	for in, want := range map[string]string{
		"$ a\n\x1b[31mboom\x1b[0m\n\n": "boom",
		"$ a\nIn Old.php line 1:\n\n  old  \n\n$ b\nGenerating\n\nIn Connection.php line 864:\n                \n  Database file does not exist.  \n                \n\nIn SQLiteConnector.php line 61:\n\n  cause\n\ninstall [--prefer-source] [--] [<packages>...]\n": "Database file does not exist.",
	} {
		w := &tailWriter{}
		w.Write([]byte(in))
		if got := w.lastLine(); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
