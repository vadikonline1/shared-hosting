package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// dockerData is the "Docker" section of a site: how each domain runs.
func (s *Server) dockerData(r *http.Request, site *store.Site, data map[string]any) {
	views := s.Sites.DockerViews(r.Context(), site, true)
	modes := map[int64]string{}
	var found []sites.DockerView
	for _, v := range views {
		modes[v.HostID] = v.Mode
		if !v.Asked {
			found = append(found, v)
		}
	}
	data["Docker"], data["DockerModes"], data["DockerFound"] = views, modes, found
}

func (s *Server) dockerSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	host, err := idParam(r, "host")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	o := sites.DockerOpts{
		Mode: r.FormValue("kind"), Path: r.FormValue("path"), Dir: r.FormValue("dir"), Service: r.FormValue("service"),
		Env: r.FormValue("env"), MountPath: r.FormValue("mount_path"),
	}
	to := fmt.Sprintf("/sites/%d#docker", site.ID)
	if p := strings.TrimSpace(r.FormValue("port")); p != "" {
		if o.Port, err = strconv.Atoi(p); err != nil {
			back(w, r, to, fmt.Errorf("port invalid"), "")
			return
		}
	}
	msg := "Domeniul folosește acum Docker"
	switch o.Mode {
	case "website":
		o.Mode, msg = sites.ModeWebsite, "Domeniul e acum doar website; containerele au fost scoase, datele lor au rămas"
	case sites.ModeBoth:
		msg = "Domeniul are acum website și Docker"
	case sites.ModeDocker:
	default:
		o.Mode = "?"
	}
	s.long(w, r, to, "Docker "+site.Domain, site.ID, func(ctx context.Context) longDone {
		err := s.Sites.SetDomainDocker(ctx, site.ID, host, o)
		if l := s.Sites.LaravelRun(site); err == nil && o.Mode == sites.ModeWebsite && l != nil && l.Running && l.Import != "" {
			return longDone{fmt.Sprintf("/sites/%d/laravel?host=%s", site.ID, url.QueryEscape(l.Host)),
				"Domeniul e acum doar website. Datele din " + l.Import + " trec acum în MariaDB; fișierul rămâne neschimbat", nil}
		}
		return longDone{to, msg, err}
	})
}

func (s *Server) dockerAction(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	host, err := idParam(r, "host")
	msg := map[string]string{"deploy": "Proiectul a fost construit din nou și rulează", "start": "Containerele au pornit",
		"stop": "Containerele au fost oprite", "restart": "Containerele au fost repornite"}[r.PathValue("op")]
	if err != nil || msg == "" {
		http.NotFound(w, r)
		return
	}
	to := fmt.Sprintf("/sites/%d#docker", site.ID)
	s.long(w, r, to, "Docker "+site.Domain, site.ID, func(ctx context.Context) longDone {
		return longDone{to, msg, s.Sites.DockerAction(ctx, site.ID, host, r.PathValue("op"))}
	})
}
