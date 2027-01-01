package wpimport

import (
	"strings"
	"testing"
)

func TestSetConstants(t *testing.T) {
	src := "<?php\n// define('WP_DEBUG', 1);\ndefine( \"WP_DEBUG\", false ); define('AUTH_KEY', 'a;b)');\nrequire 'x.php';\n"
	got, err := SetConstants(src, []Constant{{"WP_DEBUG", "true"}, {"AUTH_KEY", PHPString("n'ou")}, {"DISALLOW_FILE_EDIT", "true"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<?php\ndefine('DISALLOW_FILE_EDIT', true);", `"WP_DEBUG", true`, `'AUTH_KEY', 'n\'ou'`, "// define('WP_DEBUG', 1);", "require 'x.php';"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in\n%s", want, got)
		}
	}
	if again, _ := SetConstants(got, []Constant{{"DISALLOW_FILE_EDIT", "true"}}); again != got {
		t.Errorf("not stable:\n%s", again)
	}
	if _, err := SetConstants("text", nil); err == nil {
		t.Error("not PHP")
	}
}
