package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// redirectForm reads a redirect; an empty address is none.
func redirectForm(r *http.Request) (store.Redirect, error) {
	to := store.Redirect{Code: 302, KeepPath: r.FormValue("redirect_path") == "1"}
	if r.FormValue("redirect_code") == "301" {
		to.Code = 301
	}
	if strings.TrimSpace(r.FormValue("redirect")) == "" {
		return to, nil
	}
	var err error
	to.Target, err = ols.CheckRedirect(r.FormValue("redirect"), to.KeepPath)
	return to, err
}

// siteHostRedirect sends the visitors of one domain (host 0 = the site's own)
// to another address, or stops that.
func (s *Server) siteHostRedirect(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("host"), 10, 64)
	if err != nil || id < 0 {
		http.NotFound(w, r)
		return
	}
	name := site.Domain
	if id != 0 {
		h, err := s.Store.SiteHost(id)
		if err != nil || h.SiteID != site.ID {
			http.NotFound(w, r)
			return
		}
		name = h.Host
	}
	var to store.Redirect
	msg := "Redirecționarea lui " + name + " e oprită: vizitatorii văd din nou site-ul"
	if r.FormValue("off") != "1" {
		if to, err = redirectForm(r); err == nil && to.Target == "" {
			_, err = ols.CheckRedirect("", false)
		}
		msg = fmt.Sprintf("%s redirecționează spre %s (%d)", name, to.Target, to.Code)
	}
	if err == nil {
		err = s.Sites.SetRedirect(site.ID, id, to)
	}
	back(w, r, fmt.Sprintf("/sites/%d#domains", site.ID), err, msg)
}
