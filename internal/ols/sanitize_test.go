package ols

import (
	"os"
	"strings"
	"testing"
)

func TestPrepareServerConfig(t *testing.T) {
	in, err := os.ReadFile("testdata/httpd_config_docker.conf")
	if err != nil {
		t.Fatal(err)
	}
	out := PrepareServerConfig(string(in), "hpsites", "/usr/local/lsws/conf/hpanel/main.conf")
	for _, gone := range []string{"listener HTTP {", "listener HTTPS {", "vhTemplate docker", "nogroup", "user                             nobody"} {
		if strings.Contains(out, gone) {
			t.Errorf("still contains %q", gone)
		}
	}
	for _, kept := range []string{"listener Default{", "vhTemplate centralConfigLog", "virtualHost Example{", "user                             hpsites", "group                            hpsites", "module cache {"} {
		if !strings.Contains(out, kept) {
			t.Errorf("lost %q", kept)
		}
	}
	if n := strings.Count(out, "include /usr/local/lsws/conf/hpanel/main.conf"); n != 1 {
		t.Errorf("include count = %d", n)
	}
	if again := PrepareServerConfig(out, "hpsites", "/usr/local/lsws/conf/hpanel/main.conf"); again != out {
		t.Error("not idempotent")
	}
}
