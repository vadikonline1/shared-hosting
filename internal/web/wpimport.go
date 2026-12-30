package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type wpImportView struct {
	Last    *sites.WPImport
	Backups []sites.WPBackup
	Dumps   []string
	Hosts   []sites.HostInfo // where it can go, the site's own domain first
	Parents []string         // the domains that can have a new subdomain
}

// Suggested is the domain offered first for a backup: the one it is named
// after, or the only one. "" = the user chooses.
func (v *wpImportView) Suggested(b sites.WPBackup) string {
	for _, h := range v.Hosts {
		if b.IsOf(h.Host) {
			return h.Host
		}
	}
	if len(v.Hosts) == 1 {
		return v.Hosts[0].Host
	}
	return ""
}

var subLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$`)

// SubName is the name offered for a new subdomain: utilitati for
// utilitati.md.tar.gz.
func (v *wpImportView) SubName(b sites.WPBackup) string {
	n, _, _ := strings.Cut(strings.ToLower(path.Base(b.Path)), ".")
	if !subLabelRe.MatchString(n) || slices.ContainsFunc(v.Hosts, func(h sites.HostInfo) bool { return b.IsOf(h.Host) }) {
		return ""
	}
	return n
}

// wpImportView is nil when the site cannot take a WordPress backup.
func (s *Server) wpImportView(site *store.Site) *wpImportView {
	if !s.Sites.WPImportOn(site) {
		return nil
	}
	v := &wpImportView{Last: s.Sites.WPImport(site), Hosts: s.Sites.Hosts(site), Parents: s.Sites.Parents(site)}
	v.Backups, v.Dumps = s.Sites.WPBackups(site)
	return v
}

func (s *Server) wpImport(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	host, add := r.FormValue("host"), r.FormValue("kind") == "new"
	var err error
	if add {
		parent := r.FormValue("parent")
		if !slices.Contains(s.Sites.Parents(site), parent) {
			err = errors.New("alege domeniul pentru care creezi subdomeniul")
		}
		host = subName(r.FormValue("sub"), parent)
	}
	if err == nil {
		err = s.Sites.StartWPImport(site.ID, r.FormValue("archive"), r.FormValue("dump"), host, add)
	}
	back(w, r, fmt.Sprintf("/sites/%d/backups", site.ID), err, "Importul a pornit în "+host+".")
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
