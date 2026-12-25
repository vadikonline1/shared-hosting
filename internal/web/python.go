package web

import (
	"github.com/vadikonline1/shared-hosting/internal/pyapp"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// pythonDone confirms an action on a Python site: the daemon works in the
// background and the page shows its progress.
var pythonDone = map[string]string{
	"start":   "Aplicația pornește",
	"stop":    "Aplicația se oprește",
	"restart": "Aplicația repornește",
	"install": "Pachetele se instalează din nou, apoi aplicația repornește",
}

var pythonModes = []struct{ Key, Name string }{
	{pyapp.ModeAuto, "Detectare automată"},
	{pyapp.ModeWSGI, "WSGI (Django, Flask) · gunicorn"},
	{pyapp.ModeASGI, "ASGI (FastAPI, Django async) · uvicorn"},
	{pyapp.ModeCommand, "Comandă proprie"},
}

// pythonData is what the site page shows about a Python application.
func (s *Server) pythonData(site *store.Site, data map[string]any) {
	if !site.IsPython() {
		return
	}
	p, err := s.Store.SitePython(site.ID)
	if err != nil {
		return
	}
	data["Py"] = p
	data["PyStatus"] = s.Sites.PythonStatus(site)
	data["PyModes"] = pythonModes
	data["PyMaxWorkers"] = pyapp.MaxWorkers
	vs := s.Sites.PythonVersions()
	have := false
	for _, v := range vs {
		have = have || v == p.Version
	}
	if !have { // uninstalled since: show it, so saving does not change it silently
		vs = append([]string{p.Version}, vs...)
	}
	data["PyVersions"] = vs
}

// pythonFormData is for the "new site" dialog.
func (s *Server) pythonFormData(data map[string]any) {
	data["PyVersions"] = s.Sites.PythonVersions()
	data["PySamples"] = sites.PythonSamples
}
