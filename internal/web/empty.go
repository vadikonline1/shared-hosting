package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// siteHostEmpty deletes the files and the chosen databases of one domain
// (host 0 = the site's own). The domain and its settings stay.
func (s *Server) siteHostEmpty(w http.ResponseWriter, r *http.Request) {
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
	to := fmt.Sprintf("/sites/%d#domains", site.ID)
	if strings.ToLower(strings.TrimSpace(r.FormValue("confirm"))) != name {
		back(w, r, to, fmt.Errorf("nu am șters nimic: scrie exact %s pentru confirmare", name), "")
		return
	}
	var dbs []int64
	for _, v := range r.Form["db"] {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			http.Error(w, "bază de date necunoscută", http.StatusBadRequest)
			return
		}
		dbs = append(dbs, n)
	}
	defer s.DBAdmin.forget()
	done, err := s.Sites.EmptyHost(r.Context(), site.ID, id, dbs)
	msg := name + " a fost golit: fișierele au fost șterse"
	if len(done.DBs) > 0 {
		msg += ", împreună cu " + dbWord(len(done.DBs)) + " " + strings.Join(done.DBs, ", ")
	}
	back(w, r, to, err, msg)
}

func dbWord(n int) string {
	if n == 1 {
		return "baza de date"
	}
	return "bazele de date"
}
