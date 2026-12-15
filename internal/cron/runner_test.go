package cron

import "testing"

func TestPHPDirOK(t *testing.T) {
	for d, want := range map[string]bool{
		"/usr/local/lsws/lsphp84/bin": true, "": false, "/tmp/evil": false,
		"/usr/local/lsws/lsphp84/bin/../../../../tmp": false, "/usr/local/lsws/lsphpx/bin": false,
	} {
		if phpDirOK(d) != want {
			t.Errorf("%q", d)
		}
	}
}
