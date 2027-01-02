package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/vadikonline1/shared-hosting/internal/sites"
)

func (s *Server) laravelPage(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	data := map[string]any{"Site": site, "Off": s.Sites.LaravelOff(site)}
	if data["Off"] == "" {
		all := s.Sites.LaravelHosts(r.Context(), site)
		name := r.URL.Query().Get("host")
		if name == "" { // old links: the first domain with a project
			i := slices.IndexFunc(all, func(h sites.LaravelHost) bool { return h.WebDir != "" || len(h.Projects) > 0 })
			if i > 0 {
				name = all[i].Host
			}
		}
		h := s.hostView(r, site, name)
		data["H"], data["Hosts"] = h, slices.DeleteFunc(all, func(x sites.LaravelHost) bool { return x.ID != h.ID })
		data["Run"] = s.Sites.LaravelRun(site)
		data["Output"] = s.Sites.LaravelOutput(site.ID)
		data["Ops"] = sites.LaravelOps
		data["GitMigrate"] = s.Sites.LaravelGitMigrate(site.ID)
		_, err := s.Store.SiteGit(site.ID)
		data["HasGit"] = err == nil
	}
	s.render(w, r, "laravel", site.Domain+" · Laravel", data, "", "")
}

// laravelState answers the page while an operation runs.
func (s *Server) laravelState(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	var out struct {
		Running bool   `json:"running"`
		Step    string `json:"step"`
		Output  string `json:"output"`
	}
	if l := s.Sites.LaravelRun(site); l != nil {
		out.Running, out.Step, out.Output = l.Running, l.Step, s.Sites.LaravelOutput(site.ID)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) laravelOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	host, op, on := r.FormValue("host"), r.PathValue("op"), r.FormValue("on") == "1"
	var err error
	msg := "Operația a pornit pentru " + host + "."
	switch op {
	case "schedule", "queue-worker":
		what, name := "schedule", "Programatorul Laravel"
		if op == "queue-worker" {
			what, name = "queue", "Coada Laravel"
		}
		err = s.Sites.SetLaravelCron(site.ID, host, what, on)
		msg = name + " e oprit."
		if on {
			msg = name + " rulează în fiecare minut."
		}
	case "git-migrate":
		err = s.Sites.SetLaravelGitMigrate(site.ID, on)
		msg = "Setare salvată."
	case "off":
		err = s.Sites.LaravelStop(site.ID, host)
		msg = host + " servește din nou tot directorul."
	default:
		err = s.Sites.StartLaravel(site.ID, host, op, sites.LaravelOpts{
			Sub: r.FormValue("sub"), NewDB: r.FormValue("newdb") == "1", Migrate: r.FormValue("migrate") == "1",
			Import: r.FormValue("import")})
	}
	back(w, r, fmt.Sprintf("/sites/%d/laravel?host=%s", site.ID, url.QueryEscape(host)), err, msg)
}
