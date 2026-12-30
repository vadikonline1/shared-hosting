package sites

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/pyapp"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Python connects the panel to the daemon that runs the Python and Rust sites
// (hpanel-python.service).
type Python struct {
	File     string // applications, written here
	Status   string // the daemon's report
	LogDir   string
	Versions func() []string // installed versions, newest first
	Rust     func() string   // installed Rust version, "" = no Rust sites
}

// ErrNoPython is returned when Python sites are not available.
var ErrNoPython = errors.New("site-urile Python nu sunt activate pe acest server (cer Python și câte un utilizator Linux pe site)")

// PythonOn reports whether Python sites can be created. They always run as
// the site's own user, so the shared sites user does not support them.
func (m *Manager) PythonOn() bool {
	return m.Python != nil && m.SiteUsers != nil && m.Python.Versions != nil && len(m.Python.Versions()) > 0
}

// PythonVersions lists the versions a site can use, newest first.
func (m *Manager) PythonVersions() []string {
	if !m.PythonOn() {
		return nil
	}
	return m.Python.Versions()
}

// PythonOpts is what the Python or Rust settings form sets.
type PythonOpts struct {
	Version, Mode, Target, Command, Env, PostInstall, StaticDir, MediaDir string
	Workers                                                               int
	// Sample is the starter project of a new site: a key of PythonSamples or
	// RustSamples, "" = empty app/.
	Sample string
}

// PythonSamples are the starter projects offered.
var PythonSamples = []struct{ Key, Name string }{
	{"flask", "Flask"}, {"fastapi", "FastAPI"}, {"django", "Django"}, {"", "Fără exemplu (încarc codul meu)"},
}

// checkPython validates o into the site and its Python settings.
func (m *Manager) checkPython(site *store.Site, p *store.SitePython, o PythonOpts) error {
	if site.IsRust() {
		if m.RustVersion() == "" {
			return ErrNoRust
		}
		o.Version, o.Workers = "", 1
		if o.Mode == "" {
			o.Mode = pyapp.ModeCargo
		}
	} else {
		if !m.PythonOn() {
			return ErrNoPython
		}
		if o.Version == "" {
			o.Version = m.Python.Versions()[0]
		}
		if o.Version != p.Version && !slices.Contains(m.Python.Versions(), o.Version) {
			return fmt.Errorf("Python %q nu e instalat pe server", o.Version)
		}
		if o.Mode == "" {
			o.Mode = pyapp.ModeAuto
		}
	}
	if o.Workers == 0 {
		o.Workers = pyapp.DefaultWorkers
	}
	env, err := ParseEnv(o.Env)
	if err != nil {
		return err
	}
	clean := func(name, d string) (string, error) {
		d = strings.TrimPrefix(strings.Trim(strings.TrimSpace(d), "/"), "app/")
		if d != "" && !pyapp.ValidPublicDir(d) {
			return "", fmt.Errorf("directorul %s: o cale din app/, de ex. staticfiles", name)
		}
		return d, nil
	}
	static, err := clean("static", o.StaticDir)
	if err != nil {
		return err
	}
	media, err := clean("media", o.MediaDir)
	if err != nil {
		return err
	}
	n := *p
	n.Version, n.Mode, n.Target, n.Workers = o.Version, o.Mode, strings.TrimSpace(o.Target), o.Workers
	n.PostInstall, n.StaticDir, n.MediaDir = strings.TrimSpace(o.PostInstall), static, media
	s := *site
	s.Env, s.Cmd = strings.Join(env, "\n"), strings.TrimSpace(o.Command)
	if s.HostPort == 0 {
		s.HostPort = m.PortMin // the real one is given later
	}
	if err := m.pythonApp(&s, &n).Validate(); err != nil {
		return err
	}
	site.Env, site.Cmd, *p = s.Env, s.Cmd, n
	return nil
}

func (m *Manager) pythonApp(s *store.Site, p *store.SitePython) pyapp.App {
	env, _ := ParseEnv(s.Env)
	lang := ""
	if s.IsRust() {
		lang = pyapp.LangRust
	}
	return pyapp.App{Lang: lang, Domain: s.Domain, Slug: s.Slug, Port: s.HostPort, Python: p.Version, Mode: p.Mode, Target: p.Target,
		Command: s.Cmd, Workers: p.Workers, PostInstall: p.PostInstall, Env: env,
		Stopped: p.Stopped || s.Stopped(), Restart: s.RestartGen + s.DomainGen, Setup: p.Setup}
}

// writePython gives the daemon the current Python sites.
func (m *Manager) writePython(all []store.Site, py map[int64]store.SitePython) error {
	if m.Python == nil {
		return nil
	}
	apps := []pyapp.App{}
	for i := range all {
		p, ok := py[all[i].ID]
		if !all[i].IsNative() || !ok {
			continue
		}
		apps = append(apps, m.pythonApp(&all[i], &p))
	}
	return pyapp.Write(m.Python.File, apps)
}

// makePublicDirs creates the static and media directories. They usually
// appear only when the application is installed, and OpenLiteSpeed ignores a
// context whose directory is missing when it loads the configuration.
func (m *Manager) makePublicDirs(domain string, p store.SitePython) {
	if p.StaticDir == "" && p.MediaDir == "" {
		return
	}
	r, err := os.OpenRoot(filepath.Join(m.OLS.SiteRoot(domain), "app"))
	if err == nil {
		defer r.Close()
		for _, d := range []string{p.StaticDir, p.MediaDir} {
			if d != "" {
				err = errors.Join(err, r.MkdirAll(d, 0o775))
			}
		}
	}
	if err != nil {
		log.Printf("%s: directoarele static/media: %v", domain, err)
	}
}

// PythonStatus is the daemon's report about a site.
func (m *Manager) PythonStatus(site *store.Site) pyapp.Status {
	if m.Python == nil || !site.IsNative() {
		return pyapp.Status{}
	}
	all, err := pyapp.ReadStatus(m.Python.Status)
	if err != nil {
		return pyapp.Status{Message: "serviciul hpanel-python nu rulează"}
	}
	return all[site.Domain]
}

// PythonLogPath is the application's log, "" when there is none.
func (m *Manager) PythonLogPath(site *store.Site) string {
	if m.Python == nil || !site.IsNative() {
		return ""
	}
	return pyapp.LogPath(m.Python.LogDir, site.Domain)
}

// PythonAction runs start, stop, restart or install (requirements again,
// then a restart). The daemon does the work; the state shows its progress.
func (m *Manager) PythonAction(id int64, action string) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	if !site.IsNative() {
		return errors.New("site-ul nu e Python sau Rust")
	}
	if site.Stopped() && action != "stop" {
		return errors.New("site-ul e oprit: pornește-l mai întâi")
	}
	switch action {
	case "start", "stop":
		err = m.Store.SetPythonStopped(id, action == "stop")
	case "restart":
		err = m.Store.BumpSiteRestart(id)
	case "install":
		err = m.Store.BumpPythonSetup(id)
	default:
		return errors.New("acțiune necunoscută")
	}
	if err != nil {
		return err
	}
	return m.Apply()
}

// UpdatePython saves a site's Python settings; the daemon restarts the
// application with them.
func (m *Manager) UpdatePython(id int64, o PythonOpts) error {
	site, err := m.Store.Site(id)
	if err != nil {
		return err
	}
	p, err := m.Store.SitePython(id)
	if err != nil {
		return err
	}
	old := *p
	if err := m.checkPython(site, p, o); err != nil {
		return err
	}
	if old.Mode != p.Mode || old.PostInstall != p.PostInstall || old.Target != p.Target {
		p.Setup++ // maybe another server package, or a new command to run
	}
	if err := m.Store.UpdateApp(site); err != nil {
		return err
	}
	if err := m.Store.SaveSitePython(p); err != nil {
		return err
	}
	return m.Apply()
}

// waitPythonGone waits until the daemon has stopped a deleted site's
// application, so nothing runs as its user when that is removed.
func (m *Manager) waitPythonGone(ctx context.Context, domain string) {
	for i := 0; i < 60; i++ {
		all, err := pyapp.ReadStatus(m.Python.Status)
		if err != nil {
			return
		}
		if _, there := all[domain]; !there {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
	log.Printf("%s: aplicația Python nu s-a oprit la timp", domain)
}

// backupExcludesFor leaves out what is large and made again from the code:
// a Python site's virtual environment, a Rust site's build. root is where
// the site's directory is, as the backup names it ("" = relative).
func (m *Manager) backupExcludesFor(site *store.Site, root string) []string {
	out := slices.Clone(backupExcludes)
	switch {
	case site.IsPython():
		out = append(out, filepath.Join(root, "venv"))
	case site.IsRust():
		out = append(out, filepath.Join(root, "build"), filepath.Join(root, ".cargo"))
	}
	return out
}

// samplePython applies a starter project's settings before the site exists.
func samplePython(o *PythonOpts) error {
	switch o.Sample {
	case "", "flask", "fastapi", "axum", "actix", "rocket":
	case "django":
		if o.PostInstall == "" {
			o.PostInstall = "python manage.py migrate --noinput && python manage.py collectstatic --noinput"
		}
		if o.StaticDir == "" {
			o.StaticDir = "staticfiles"
		}
		if !strings.Contains("\n"+o.Env, "\nSECRET_KEY=") {
			o.Env = strings.TrimSpace("SECRET_KEY=" + auth.RandomToken(48) + "\n" + o.Env)
		}
	default:
		return errors.New("exemplu necunoscut")
	}
	return nil
}

func writePythonSample(dir, sample string) error {
	for name, text := range appSamples[sample] {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o775); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(text), 0o664); err != nil {
			return err
		}
	}
	return nil
}

// appSamples holds the files of all starter projects (see also rust.go).
var appSamples = map[string]map[string]string{
	"flask": {
		"requirements.txt": "flask\n",
		"app.py": `# Exemplu creat de hpanel. Înlocuiește cu aplicația ta.
import os
import platform

from flask import Flask

app = Flask(__name__)


@app.get("/")
def index():
    return f"Salut de la Flask (Python {platform.python_version()}) pe {os.environ.get('SITE')}\n"
`,
	},
	"fastapi": {
		"requirements.txt": "fastapi\n",
		"main.py": `# Exemplu creat de hpanel. Înlocuiește cu aplicația ta.
import os
import platform

from fastapi import FastAPI

app = FastAPI(title=os.environ.get("SITE", "app"))


@app.get("/")
async def index():
    return {"mesaj": "Salut de la FastAPI", "python": platform.python_version(), "site": os.environ.get("SITE")}
`,
	},
	"django": {
		"requirements.txt": "django\n",
		"manage.py": `#!/usr/bin/env python
import os
import sys

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "proiect.settings")
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)
`,
		"proiect/__init__.py": "",
		"proiect/wsgi.py": `import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "proiect.settings")
application = get_wsgi_application()
`,
		"proiect/asgi.py": `import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "proiect.settings")
application = get_asgi_application()
`,
		"proiect/urls.py": `import platform

from django.contrib import admin
from django.http import HttpResponse
from django.urls import path


def index(request):
    return HttpResponse(f"Salut de la Django (Python {platform.python_version()}) pe {request.get_host()}\n", content_type="text/plain; charset=utf-8")


urlpatterns = [path("", index), path("admin/", admin.site.urls)]
`,
		"proiect/settings.py": `# Exemplu creat de hpanel. SITE și SECRET_KEY vin din variabilele de mediu
# ale site-ului (panel -> Aplicație).
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.environ["SECRET_KEY"]
DEBUG = False

SITE = os.environ["SITE"]
ALLOWED_HOSTS = [SITE, "." + SITE]
CSRF_TRUSTED_ORIGINS = ["https://" + SITE, "https://*." + SITE]
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "proiect.urls"
WSGI_APPLICATION = "proiect.wsgi.application"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]
# Pentru MariaDB sau PostgreSQL creează baza din panel -> Baze de date.
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}}

LANGUAGE_CODE = "ro"
TIME_ZONE = "Europe/Bucharest"
USE_TZ = True

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"
`,
	},
}
