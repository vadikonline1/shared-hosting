package ols

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/waf"
)

func TestRenderWAF(t *testing.T) {
	r := newRenderer(t)
	d := filepath.Dir(r.ConfDir)
	mod := filepath.Join(d, "modules")
	os.Mkdir(mod, 0o755)
	os.MkdirAll(r.ConfDir, 0o750)
	r.WAFModule, r.WAFLog = filepath.Join(mod, "mod_security.so"), filepath.Join(d, "waf.log")
	sites := []Site{
		{Domain: "a.ro", Slug: "a_ro", Kind: "php", WAFKey: "a_ro", WAFRules: waf.SiteRules("a_ro", waf.Block, true, nil)},
		{Domain: "b.ro", Slug: "b_ro", Kind: "static", WAFKey: "b_ro"},
	}
	conf := func(n string) string { t.Helper(); return read(t, filepath.Join(r.ConfDir, n)) }
	render := func() {
		t.Helper()
		if err := r.RenderAll(sites); err != nil {
			t.Fatal(err)
		}
	}
	// Half of it would let the site run before the check.
	os.WriteFile(r.WAFModule, nil, 0o755)
	render()
	if strings.Contains(conf("main.conf")+conf("vhosts/site_a_ro.conf"), "mod_security") {
		t.Error("on without the module that waits for the body")
	}
	os.WriteFile(filepath.Join(mod, waf.BodyModule), nil, 0o755)
	render()
	if m := conf("main.conf"); !strings.Contains(m, "module mod_security {\n  ls_enabled              1\n  modsecurity             off") ||
		!strings.Contains(m, "module hpanel_body {\n  ls_enabled              0") {
		t.Error(m)
	}
	if a := conf("vhosts/site_a_ro.conf"); !strings.Contains(a, "modsecurity_rules_file  "+r.WAFDir()+"/site_a_ro.conf\n") || !strings.Contains(a, "module hpanel_body {\n  ls_enabled              1") {
		t.Error(a)
	}
	if strings.Contains(conf("vhosts/site_b_ro.conf"), "module mod_security") {
		t.Error("b.ro has it off")
	}
	if !strings.Contains(conf("waf/site_a_ro.conf"), "a_ro block") {
		t.Error("rules of a.ro")
	}
	// The log is the panel's before the web server opens it as root.
	if fi, err := os.Stat(r.WAFLog); err != nil || fi.Mode().Perm() != 0o600 {
		t.Error(fi, err)
	}
	sites[0].WAFRules = ""
	render()
	if _, err := os.Stat(filepath.Join(r.WAFDir(), "site_a_ro.conf")); err == nil {
		t.Error("old rules left")
	}
}
