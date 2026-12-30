package web

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type wpImportView struct {
	Last    *sites.WPImport
	Backups []sites.WPBackup
	Dumps   []string
}

// wpImportView is nil when the site cannot take a WordPress backup.
func (s *Server) wpImportView(site *store.Site) *wpImportView {
	if !s.Sites.WPImportOn(site) {
		return nil
	}
	v := &wpImportView{Last: s.Sites.WPImport(site)}
	v.Backups, v.Dumps = s.Sites.WPBackups(site)
	return v
}

func (s *Server) wpImport(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	err := s.Sites.StartWPImport(site.ID, r.FormValue("archive"), r.FormValue("dump"))
	back(w, r, fmt.Sprintf("/sites/%d/backups", site.ID), err, "Importul a pornit.")
}

// wpImportState answers the page while an import runs.
func (s *Server) wpImportState(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	var out struct {
		Running bool   `json:"running"`
		Step    string `json:"step"`
	}
	if l := s.Sites.WPImport(site); l != nil {
		out.Running, out.Step = l.Running, l.Step
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}
