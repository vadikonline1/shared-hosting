package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// hostsData is the "Domenii" tab of a site.
func (s *Server) hostsData(site *store.Site, data map[string]any) {
	data["Hosts"] = s.Sites.Hosts(site)
	data["Parents"] = s.Sites.Parents(site)
	empty, ids := s.Sites.EmptyHosts(site), map[int64]bool{}
	for _, h := range empty {
		ids[h.ID] = true
	}
	data["EmptyHosts"], data["CanEmpty"] = empty, ids
	dbs, _ := s.Store.Databases(site.ID)
	data["DBHosts"] = s.Sites.DatabaseHosts(site, dbs)
}

// sitesTableData adds what the site list shows under each site.
func (s *Server) sitesTableData(list []store.Site, data map[string]any) map[string]any {
	hosts, _ := s.Store.AllSiteHosts()
	// On HTTPS, with their own certificate or their parent domain's.
	siteSSL, hostSSL := map[int64]bool{}, map[int64]bool{}
	var parents []string
	for i := range list {
		parents = append(parents, s.Sites.Parents(&list[i])...)
		siteSSL[list[i].ID] = s.https(&list[i])
		for _, h := range hosts[list[i].ID] {
			hostSSL[h.ID] = h.SSL || s.Sites.SharedCert(h.Host) != ""
		}
	}
	data["Redirects"], _ = s.Store.Redirects()
	data["SiteHosts"], data["SiteSSL"], data["HostSSL"], data["Parents"] = hosts, siteSSL, hostSSL, parents
	return data
}

// subName is the full name of a subdomain typed as "blog" or "blog.example.ro".
func subName(name, parent string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if strings.HasSuffix(name, "."+parent) {
		return name
	}
	return name + "." + parent
}

// addSubdomain creates a subdomain of any domain the user can manage.
func (s *Server) addSubdomain(w http.ResponseWriter, r *http.Request) {
	list, err := s.visibleSites(r)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	parent := r.FormValue("parent")
	for i := range list {
		if slices.Contains(s.Sites.Parents(&list[i]), parent) {
			s.addHost(w, r, &list[i], subName(r.FormValue("name"), parent), "Subdomeniu creat")
			return
		}
	}
	back(w, r, "/sites", errors.New("alege domeniul pentru care creezi subdomeniul"), "")
}

func (s *Server) addHost(w http.ResponseWriter, r *http.Request, site *store.Site, name, done string) {
	// Checked first: a typing mistake should not leave a half-made domain.
	to, err := redirectForm(r)
	if err != nil {
		back(w, r, fmt.Sprintf("/sites/%d#domains", site.ID), fmt.Errorf("%s nu a fost creat: %w", name, err), "")
		return
	}
	h, err := s.Sites.AddHost(r.Context(), site.ID, name, r.FormValue("cloudflare") == "1" && user(r).IsAdmin())
	msg := ""
	if h != nil && to.Target != "" {
		if rerr := s.Sites.SetRedirect(site.ID, h.ID, to); rerr != nil {
			err = errors.Join(err, fmt.Errorf("%s a fost creat, dar fără redirecționare: %w", h.Host, rerr))
		}
	}
	if h != nil {
		msg = fmt.Sprintf("%s: %s, cu folderul %s", done, h.Host, h.DocRoot())
		if to.Target != "" {
			msg = fmt.Sprintf("%s: %s, redirecționat spre %s", done, h.Host, to.Target)
		}
		if by := s.Sites.SharedCert(h.Host); by != "" {
			msg += ". HTTPS e activ, cu certificatul lui " + by
		} else if s.Sites.SSLAuto() {
			msg += ". Certificatul SSL se emite singur, în câteva minute, dacă DNS-ul duce spre acest server"
		}
	}
	back(w, r, fmt.Sprintf("/sites/%d#domains", site.ID), err, msg)
}

// siteHostAdd adds another domain to a site. Only administrators: a name
// that is not under the client's own domains could be someone else's.
func (s *Server) siteHostAdd(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.siteFromPath(w, r); ok {
		s.addHost(w, r, site, r.FormValue("host"), "Domeniu adăugat")
	}
}

func (s *Server) siteHostOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "host")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	to, msg := fmt.Sprintf("/sites/%d#domains", site.ID), ""
	switch r.PathValue("op") {
	case "ssl":
		var res sites.Issued
		res, err = s.Sites.IssueHostSSL(issueCtx(r), site.ID, id)
		msg = issuedMsg(res)
		to = s.sslReturn(r, to)
	case "delete":
		if h, herr := s.Store.SiteHost(id); herr != nil || !user(r).IsAdmin() && !s.Sites.IsSubdomain(site, h.Host) {
			http.Error(w, "doar administratorii șterg domeniile suplimentare", http.StatusForbidden)
			return
		}
		withFiles := r.FormValue("files") == "1"
		err = s.Sites.DeleteHost(r.Context(), site.ID, id, withFiles)
		msg = "Domeniul a fost scos din site; folderul lui a rămas în public_html/"
		if withFiles {
			msg = "Domeniul și fișierele lui au fost șterse"
		}
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, to, err, msg)
}

// siteDomainDir moves an older site's files to public_html/<domain>.
func (s *Server) siteDomainDir(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	note, err := s.Sites.UseDomainDir(site.ID)
	msg := "Fișierele site-ului sunt acum în public_html/" + site.Domain
	if note != "" {
		msg += ". " + note
	}
	back(w, r, fmt.Sprintf("/sites/%d#domains", site.ID), err, msg)
}

// keepDocRoot refuses to delete or rename a directory that a domain is
// served from.
func (s *Server) keepDocRoot(site *store.Site, p string) error {
	p = files.Clean(p)
	if p == files.PublicDir || slices.Contains(s.Sites.DocRoots(site), p) {
		return fmt.Errorf("%s e folderul unui domeniu al site-ului: domeniile se șterg din tab-ul Domenii", p)
	}
	return nil
}
