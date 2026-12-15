package web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func urlq(s string) string {
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return url.QueryEscape(s)
}

// --- login ---

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "login", "Autentificare", nil, "", "")
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	token, err := s.Auth.Login(clientIP(r), r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login", "Autentificare", nil, "", err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: auth.CookieName, Value: token, Path: "/", HttpOnly: true,
		Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionTTL.Seconds()),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, _ := r.Cookie(auth.CookieName); c != nil {
		s.Auth.Logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: auth.CookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- sites ---

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.Sites()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "dashboard", "Site-uri", map[string]any{
		"Sites": list, "PHP": s.PHP, "PanelCert": s.Sites.OLS.PanelHasCert(),
	}, "", "")
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	site, err := s.Sites.Create(r.FormValue("domain"), r.FormValue("kind"), r.FormValue("panel_alias") == "1")
	if err != nil && site == nil {
		back(w, r, "/", err, "")
		return
	}
	back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, "Site creat: "+site.Domain)
}

func (s *Server) site(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	dbs, err := s.Store.Databases(site.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "site", site.Domain, map[string]any{
		"Site": site, "DBs": dbs, "Root": s.Sites.OLS.SiteRoot(site.Domain),
	}, "", "")
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	if r.FormValue("confirm") != site.Domain {
		back(w, r, fmt.Sprintf("/sites/%d", site.ID), fmt.Errorf("scrie exact %s pentru confirmare", site.Domain), "")
		return
	}
	if err := s.Sites.Delete(r.Context(), site.ID); err != nil {
		back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, "")
		return
	}
	back(w, r, "/", nil, "Site șters: "+site.Domain)
}

func (s *Server) siteSSL(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	err := s.Sites.IssueSSL(r.Context(), site.ID)
	back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, "Certificat SSL emis și instalat")
}

func (s *Server) panelSSL(w http.ResponseWriter, r *http.Request) {
	err := s.Sites.IssuePanelSSL(r.Context())
	back(w, r, "/", err, "Certificat emis pentru "+s.PanelHost)
}

// --- databases ---

func (s *Server) createDB(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	d, pass, err := s.Sites.CreateDatabase(r.Context(), site.ID, r.FormValue("name"))
	if err != nil {
		back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, "")
		return
	}
	dbs, _ := s.Store.Databases(site.ID)
	// The password is shown once, on this response, and never stored.
	s.render(w, r, "site", site.Domain, map[string]any{
		"Site": site, "DBs": dbs, "Root": s.Sites.OLS.SiteRoot(site.Domain),
		"NewDB": d, "NewPass": pass,
	}, "Baza de date a fost creată. Copiază parola acum: nu va mai fi afișată.", "")
}

func (s *Server) deleteDB(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	dbID, err := idParam(r, "db")
	if err == nil {
		err = s.Sites.DeleteDatabase(r.Context(), site.ID, dbID)
	}
	back(w, r, fmt.Sprintf("/sites/%d", site.ID), err, "Baza de date a fost ștearsă")
}

// --- file manager ---

func (s *Server) openFM(w http.ResponseWriter, r *http.Request) (*store.Site, *files.FM, bool) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return nil, nil, false
	}
	fm, err := files.Open(s.Sites.OLS.SiteRoot(site.Domain))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return nil, nil, false
	}
	return site, fm, true
}

func (s *Server) files(w http.ResponseWriter, r *http.Request) {
	site, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	dir := files.Clean(r.URL.Query().Get("p"))
	entries, err := fm.List(dir)
	if err != nil {
		if dir != "." {
			back(w, r, fmt.Sprintf("/sites/%d/files", site.ID), err, "")
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "files", site.Domain+" · fișiere", map[string]any{
		"Site": site, "Dir": dir, "Entries": entries,
	}, "", "")
}

func (s *Server) editFile(w http.ResponseWriter, r *http.Request) {
	site, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	p := files.Clean(r.URL.Query().Get("p"))
	text, err := fm.ReadText(p)
	if err != nil {
		back(w, r, fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(path.Dir(p))), err, "")
		return
	}
	s.render(w, r, "edit", p, map[string]any{"Site": site, "Path": p, "Text": text}, "", "")
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	_, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	p := files.Clean(r.URL.Query().Get("p"))
	f, err := fm.Open(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(path.Base(p)))
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	_, _ = io.Copy(w, f)
}

func (s *Server) fileOp(w http.ResponseWriter, r *http.Request) {
	site, fm, ok := s.openFM(w, r)
	if !ok {
		return
	}
	defer fm.Close()
	dir := files.Clean(r.FormValue("dir"))
	to := fmt.Sprintf("/sites/%d/files?p=%s", site.ID, urlq(dir))
	var err error
	var msg string
	switch r.PathValue("op") {
	case "upload":
		if r.MultipartForm == nil {
			err = fmt.Errorf("lipsește fișierul")
			break
		}
		n := 0
		for _, fh := range r.MultipartForm.File["file"] {
			var f io.ReadCloser
			if f, err = fh.Open(); err != nil {
				break
			}
			err = fm.Upload(dir, path.Base(fh.Filename), f)
			f.Close()
			if err != nil {
				break
			}
			n++
		}
		msg = fmt.Sprintf("%d fișier(e) încărcate", n)
	case "mkdir":
		err = fm.Mkdir(path.Join(dir, r.FormValue("name")))
		msg = "Director creat"
	case "newfile":
		err = fm.WriteText(path.Join(dir, r.FormValue("name")), "")
		msg = "Fișier creat"
	case "rename":
		err = fm.Rename(r.FormValue("path"), path.Join(dir, r.FormValue("name")))
		msg = "Redenumit"
	case "delete":
		err = fm.Remove(r.FormValue("path"))
		msg = "Șters"
	case "chmod":
		var m uint64
		m, err = strconv.ParseUint(strings.TrimSpace(r.FormValue("mode")), 8, 32)
		if err == nil {
			err = fm.Chmod(r.FormValue("path"), modeOf(m))
		}
		msg = "Permisiuni schimbate"
	case "save":
		p := files.Clean(r.FormValue("path"))
		err = fm.WriteText(p, strings.ReplaceAll(r.FormValue("content"), "\r\n", "\n"))
		to = fmt.Sprintf("/sites/%d/files/edit?p=%s", site.ID, urlq(p))
		msg = "Salvat"
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, to, err, msg)
}
