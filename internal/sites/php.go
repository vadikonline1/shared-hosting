package sites

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/phpext"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Settings with the server's defaults for PHP sites, in the same form as a
// site's own (store.Site.PHPExt and PHPIni).
const (
	SettingPHPExt = "php_ext"
	SettingPHPIni = "php_ini"
)

// serverPHPDir is the configuration of the webmail and phpMyAdmin: the
// default extensions, whatever the sites' defaults were changed to. No site
// directory has this name ("hp_…" or "site_…").
const serverPHPDir = "server"

// php returns what the PHP of a version offers.
func (m *Manager) php(version string) (*phpext.PHP, error) {
	if m.PHPIniDir == "" {
		return nil, errors.New("extensiile per site nu sunt pornite pe acest server: rulează din nou install.sh")
	}
	b := m.phpBinary(version)
	if b == "" {
		b = m.OLS.PHPBinary
	}
	return phpext.Discover(b)
}

func (m *Manager) phpDirName(s *store.Site) string {
	if u := m.siteUser(s); u != "" {
		return u
	}
	return "site_" + s.Slug
}

// phpScanDir is a PHP site's written configuration, "" when it has none.
func (m *Manager) phpScanDir(s *store.Site) string {
	if m.PHPIniDir == "" || s.Kind != "php" {
		return ""
	}
	p := filepath.Join(m.PHPIniDir, m.phpDirName(s), "conf.d")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

func (m *Manager) phpDefaults() (phpext.Delta, phpext.Values) {
	return phpext.ParseDelta(m.Store.Setting(SettingPHPExt)), iniOf(m.Store.Setting(SettingPHPIni))
}

// iniOf reads values that were checked when they were saved.
func iniOf(text string) phpext.Values {
	v, err := phpext.ParseINI(text)
	if err != nil {
		log.Printf("php.ini salvat: %v", err)
		return phpext.Values{}
	}
	return v
}

// writePHP writes the PHP configuration of every PHP site, by site id. A
// site it fails for runs with the server's configuration, as without this
// feature.
func (m *Manager) writePHP(all []store.Site) map[int64]phpext.Dir {
	out := map[int64]phpext.Dir{}
	m.OLS.PHPIniDir, m.OLS.PHPIniHash = "", ""
	if m.PHPIniDir == "" {
		return out
	}
	defExt, defINI := m.phpDefaults()
	keep := map[string]bool{serverPHPDir: true}
	if p, err := m.php(""); err != nil {
		log.Printf("extensii PHP: %v", err)
	} else if d, err := p.Write(m.PHPIniDir, serverPHPDir, p.Enabled(), nil, nil); err != nil {
		log.Printf("extensii PHP: %v", err)
	} else {
		m.OLS.PHPIniDir, m.OLS.PHPIniHash = d.Path, d.Hash
	}
	for i := range all {
		s := &all[i]
		if s.Kind != "php" {
			continue
		}
		name := m.phpDirName(s)
		p, err := m.php(s.PHPVersion)
		if err == nil {
			var d phpext.Dir
			if d, err = p.Write(m.PHPIniDir, name, p.Enabled(defExt, phpext.ParseDelta(s.PHPExt)), defINI, iniOf(s.PHPIni)); err == nil {
				out[s.ID] = d
				keep[name] = true
			}
		}
		if err != nil {
			log.Printf("extensii PHP %s: %v", s.Domain, err)
		}
	}
	if err := phpext.Prune(m.PHPIniDir, keep); err != nil {
		log.Printf("extensii PHP: %v", err)
	}
	return out
}

// PHPExtRow is one extension in the panel.
type PHPExtRow struct {
	phpext.Ext
	On, Changed, AdminOnly bool
}

// PHPFieldRow is one common php.ini directive in the panel.
type PHPFieldRow struct {
	phpext.Field
	Value  string // set here ("" = not)
	Parent string // what applies otherwise
}

// PHPView is the PHP tab of a site, or the server's defaults.
type PHPView struct {
	Err      string // why there is nothing to choose from
	Exts     []PHPExtRow
	Builtin  []phpext.Ext
	OnCount  int
	Changed  int
	Fields   []PHPFieldRow
	Extra    string // the other directives, as php.ini lines
	IniCount int
	Full     string // everything set, server's defaults included
}

func (m *Manager) phpView(version string, extOver, extOwn phpext.Delta, iniOver, iniOwn phpext.Values) PHPView {
	var v PHPView
	p, err := m.php(version)
	if err != nil {
		v.Err = err.Error()
		return v
	}
	under, on := p.Enabled(extOver), p.Enabled(extOver, extOwn)
	for _, e := range p.Exts {
		if e.Builtin {
			v.Builtin = append(v.Builtin, e)
			continue
		}
		r := PHPExtRow{Ext: e, On: on[e.Key], Changed: on[e.Key] != under[e.Key], AdminOnly: phpext.AdminOnly[e.Key]}
		if r.On {
			v.OnCount++
		}
		if r.Changed {
			v.Changed++
		}
		v.Exts = append(v.Exts, r)
	}
	rest := phpext.Values{}
	full := phpext.Values{}
	for k, x := range iniOver {
		full[k] = x
	}
	for k, x := range iniOwn {
		rest[k], full[k] = x, x
	}
	v.IniCount, v.Full = len(iniOwn), full.INI()
	for _, f := range phpext.Fields {
		r := PHPFieldRow{Field: f, Value: iniOwn[f.Key], Parent: p.INI[f.Key]}
		if x, ok := iniOver[f.Key]; ok {
			r.Parent = x
		}
		if f.Bool {
			r.Parent = map[bool]string{true: "On", false: "Off"}[r.Parent == "1" || strings.EqualFold(r.Parent, "on")]
		}
		delete(rest, f.Key)
		v.Fields = append(v.Fields, r)
	}
	v.Extra = rest.INI()
	return v
}

// PHPSiteView is the PHP tab of a site.
func (m *Manager) PHPSiteView(s *store.Site) PHPView {
	e, i := m.phpDefaults()
	return m.phpView(s.PHPVersion, e, phpext.ParseDelta(s.PHPExt), i, iniOf(s.PHPIni))
}

// PHPDefaultsView is the same for the defaults of all PHP sites.
func (m *Manager) PHPDefaultsView() PHPView {
	e, i := m.phpDefaults()
	return m.phpView("", nil, e, nil, i)
}

func (m *Manager) phpSite(id int64) (*store.Site, error) {
	s, err := m.Store.Site(id)
	if err == nil && s.Kind != "php" {
		err = errors.New("site-ul nu e PHP")
	}
	return s, err
}

func wanted(keys []string) map[string]bool {
	on := map[string]bool{}
	for _, k := range keys {
		on[k] = true
	}
	return on
}

// SetPHPExtensions saves which extensions a site runs with (all the ones
// that should be on). reset goes back to the server's defaults. Only an
// administrator changes the extensions that get around the site's limits.
func (m *Manager) SetPHPExtensions(id int64, keys []string, reset, admin bool) error {
	s, err := m.phpSite(id)
	if err != nil {
		return err
	}
	p, err := m.php(s.PHPVersion)
	if err != nil {
		return err
	}
	def, _ := m.phpDefaults()
	old := phpext.ParseDelta(s.PHPExt)
	was := p.Enabled(def, old)
	want := wanted(keys)
	if reset {
		want = p.Enabled(def)
	}
	if !admin {
		for k := range phpext.AdminOnly {
			want[k] = was[k]
		}
	}
	d, err := p.Change(want, was, old, def)
	if err != nil {
		return err
	}
	on := p.Enabled(def, d)
	if s.CMS == "wordpress" && p.Ext("mysqli") != nil && !on["mysqli"] {
		return errors.New("WordPress are nevoie de mysqli")
	}
	if err := p.Test(on); err != nil {
		return err
	}
	if err := m.Store.SetSitePHPExt(id, d.String()); err != nil {
		return err
	}
	return m.Apply()
}

// checkINI refuses directives that this PHP does not know.
func checkINI(p *phpext.PHP, v phpext.Values) error {
	if u := p.Unknown(v); len(u) > 0 {
		return fmt.Errorf("directive necunoscute de PHP: %s", strings.Join(u, ", "))
	}
	return nil
}

// SetPHPIni saves a site's own php.ini values ("" = the server's defaults).
func (m *Manager) SetPHPIni(id int64, text string) error {
	s, err := m.phpSite(id)
	if err != nil {
		return err
	}
	p, err := m.php(s.PHPVersion)
	if err != nil {
		return err
	}
	v, err := phpext.ParseINI(text)
	if err != nil {
		return err
	}
	if err := checkINI(p, v); err != nil {
		return err
	}
	if err := m.Store.SetSitePHPIni(id, v.INI()); err != nil {
		return err
	}
	return m.Apply()
}

// SetPHPDefaultExtensions saves the extensions of the sites that did not
// choose, checked with every installed PHP version.
func (m *Manager) SetPHPDefaultExtensions(keys []string, reset bool) error {
	p, err := m.php("")
	if err != nil {
		return err
	}
	old := phpext.ParseDelta(m.Store.Setting(SettingPHPExt))
	d := phpext.Delta{}
	if !reset {
		if d, err = p.Change(wanted(keys), p.Enabled(old), old); err != nil {
			return err
		}
	}
	for _, v := range m.PHPVersions() {
		q, err := m.php(v)
		if err == nil {
			err = q.Test(q.Enabled(d))
		}
		if err != nil {
			return fmt.Errorf("PHP %s: %w", v, err)
		}
	}
	if err := m.Store.SetSetting(SettingPHPExt, d.String()); err != nil {
		return err
	}
	return m.Apply()
}

// SetPHPDefaultIni saves the php.ini values of all PHP sites.
func (m *Manager) SetPHPDefaultIni(text string) error {
	p, err := m.php("")
	if err != nil {
		return err
	}
	v, err := phpext.ParseINI(text)
	if err != nil {
		return err
	}
	if err := checkINI(p, v); err != nil {
		return err
	}
	if err := m.Store.SetSetting(SettingPHPIni, v.INI()); err != nil {
		return err
	}
	return m.Apply()
}
