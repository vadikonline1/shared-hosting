package waf

import (
	"bytes"
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// BodyModule is the web server module that makes it wait for the whole body of
// a request, so that the filter reads it before the site does. See
// body/hpanel_body.c.
const BodyModule = "hpanel_body.so"

//go:embed body/*.so
var bodyFS embed.FS

// InstallBody writes the module into the web server's modules directory. It
// runs as root, from the installer.
func InstallBody(dir string) error {
	b, err := bodyFS.ReadFile("body/hpanel_body_" + runtime.GOARCH + ".so")
	if err != nil {
		return fmt.Errorf("filtrul web nu are modul pentru %s", runtime.GOARCH)
	}
	dst := filepath.Join(dir, BodyModule)
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, b) {
		return nil
	}
	// A new file, not a rewrite: the running web server has the old one mapped.
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
