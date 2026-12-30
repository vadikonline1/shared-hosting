package web

import (
	"net/http"
	"strconv"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type engineView struct {
	sites.SearchEngine
	Keys []store.SiteKey
}

// keysData is the "Motoare de căutare" part of the site page.
func (s *Server) keysData(site *store.Site, data map[string]any) {
	keys, _ := s.Store.SiteKeys(site.ID)
	var list []engineView
	for _, e := range sites.SearchEngines {
		v := engineView{SearchEngine: e}
		for _, k := range keys {
			if k.Engine == e.ID {
				v.Keys = append(v.Keys, k)
			}
		}
		list = append(list, v)
	}
	data["Engines"] = list
	data["OwnDNS"] = s.Sites.OwnDNS(site)
}

func keysTab(site *store.Site) string {
	return "/sites/" + strconv.FormatInt(site.ID, 10) + "#overview"
}

func (s *Server) keyAdd(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.siteFromPath(w, r); ok {
		msg, err := s.Sites.AddSiteKey(r.Context(), site.ID, r.FormValue("search"), r.FormValue("key"))
		back(w, r, keysTab(site), err, msg)
	}
}

func (s *Server) keyOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "key")
	msg := "Cheie ștearsă"
	if err == nil {
		switch r.PathValue("op") {
		case "check":
			msg, err = s.Sites.CheckSiteKey(r.Context(), site.ID, id)
		case "delete":
			err = s.Sites.DeleteSiteKey(r.Context(), site.ID, id)
		default:
			http.NotFound(w, r)
			return
		}
	}
	back(w, r, keysTab(site), err, msg)
}
