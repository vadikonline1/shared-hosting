package web

import (
	"net/http"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
)

// visibleSites returns every site for admins and the assigned ones for
// clients.
func (s *Server) visibleSites(r *http.Request) ([]store.Site, error) {
	list, err := s.Store.Sites()
	if err != nil {
		return nil, err
	}
	if u := user(r); !u.IsAdmin() {
		var mine []store.Site
		for _, st := range list {
			if s.Store.CanAccess(u.ID, st.ID) {
				mine = append(mine, st)
			}
		}
		list = mine
	}
	return list, nil
}

// siteFormData is what the "new site" dialog needs.
func (s *Server) siteFormData(r *http.Request, data map[string]any) map[string]any {
	data["LaravelOn"] = s.Sites.LaravelOff(&store.Site{Kind: "php"}) == ""
	data["CMSOn"] = s.Sites.WordPress != nil && s.Sites.DB != nil
	if u := user(r); u != nil {
		data["MyEmail"] = u.Email
	}
	data["PHP"] = s.PHP
	data["NodeVersions"] = sites.NodeVersions
	s.pythonFormData(data)
	data["CFReady"] = s.Store.Setting(sites.SettingCFToken) != ""
	return data
}

type dashStats struct {
	Sites, SSL, Apps, DBs, Mail, Users, Rules int
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	list, err := s.visibleSites(r)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	st := dashStats{Sites: len(list)}
	for i := range list {
		if s.https(&list[i]) {
			st.SSL++
		}
		if list[i].IsProxied() {
			st.Apps++
		}
		if dbs, err := s.Store.Databases(list[i].ID); err == nil {
			st.DBs += len(dbs)
		}
		if s.Store.MailEnabled(list[i].ID) {
			st.Mail++
		}
	}
	data := s.sitesTableData(list, map[string]any{"Sites": list, "Stats": &st})
	if user(r).IsAdmin() {
		read := s.SysInfo
		if read == nil {
			read = sysinfo.Reader{}.Read
		}
		data["Sys"] = read()
		data["PanelCert"] = s.Sites.OLS.PanelHasCert()
		runs, _ := s.Store.BackupRuns(6)
		data["Runs"] = runs
		audit, _ := s.Store.Audit(8)
		data["Audit"] = audit
		if users, err := s.Store.Users(); err == nil {
			st.Users = len(users)
		}
		if rules, err := s.Store.FirewallRules(); err == nil {
			st.Rules = len(rules)
		}
		data["MailOn"] = s.Sites.MailOn()
		data["BackupOn"] = s.Sites.Backups != nil
		data["Captcha"] = s.captcha().On()
		data["Updates"] = s.UpdateStatus != ""
	}
	s.render(w, r, "dashboard", "Panou de control", s.siteFormData(r, data), "", "")
}

func (s *Server) sitesPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.visibleSites(r)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "sites", "Site-uri", s.siteFormData(r, s.sitesTableData(list, map[string]any{"Sites": list})), "", "")
}
