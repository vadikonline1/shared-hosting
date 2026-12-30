package install

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// When a service reaches systemd's start limit (by default 5 starts in 10
// seconds), the .path unit that starts it fails too and stays off: the panel
// could not create sites or apply the firewall any more until a restart of
// the server.
func TestPathServicesStartLimit(t *testing.T) {
	paths, _ := filepath.Glob("systemd/*.path")
	if len(paths) < 5 {
		t.Fatalf("%d .path units", len(paths))
	}
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		m := regexp.MustCompile(`(?m)^Unit=(\S+)$`).FindSubmatch(b)
		if m == nil {
			t.Errorf("%s: no Unit=", p)
			continue
		}
		svc, err := os.ReadFile("systemd/" + string(m[1]))
		if err != nil {
			t.Error(err)
			continue
		}
		unit, _, _ := strings.Cut(string(svc[strings.Index(string(svc), "[Unit]"):]), "\n[Service]")
		if !strings.Contains(unit, "\nStartLimitIntervalSec=0\n") && !strings.Contains(unit, "\nStartLimitBurst=200\n") {
			t.Errorf("%s: %s has the default start limit in [Unit]", p, m[1])
		}
	}
}
