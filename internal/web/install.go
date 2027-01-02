package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// subSites are the sites on subdomains of a site, for its pages. Clients see
// only their own; who is the user's name.
func (s *Server) subSites(site *store.Site, who string, admin bool) []store.Site {
	list := s.Sites.SubSites(site)
	if admin || len(list) == 0 {
		return list
	}
	u, err := s.Store.UserByName(who)
	return slices.DeleteFunc(list, func(x store.Site) bool { return err != nil || !s.Store.CanAccess(u.ID, x.ID) })
}

func (s *Server) installPage(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.siteFromPath(w, r); ok {
		h := s.hostView(r, site, r.URL.Query().Get("host"))
		canWP := false
		if s.Sites.WPOff(site) == "" {
			for _, x := range s.Sites.Hosts(site) {
				canWP = canWP || x.ID == h.ID && s.Sites.WPCanInstall(site, x)
			}
		}
		g, _ := s.Store.SiteGit(site.ID)
		gitOn := ""
		if g != nil {
			gitOn = s.Sites.GitHost(site, g.Target)
		}
		data := s.siteFormData(r, map[string]any{"Site": site, "Targets": s.Sites.InstallTargets(site), "Parents": s.Sites.Parents(site),
			"Install": true, "H": h, "CanWP": canWP, "GitOn": gitOn, "Pick": r.FormValue("kind"), "Host": r.FormValue("host")})
		s.render(w, r, "install", site.Domain+" · Instalare", data, "", "")
	}
}

func (s *Server) install(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	to := fmt.Sprintf("/sites/%d/install", site.ID)
	o := sites.InstallOpts{Host: r.FormValue("host"), Admin: user(r).IsAdmin(), CreateOpts: createOpts(r)}
	if o.Host == "" {
		parent := r.FormValue("parent")
		if r.FormValue("name") == "" || !slices.Contains(s.Sites.Parents(site), parent) {
			back(w, r, to, errors.New("scrie numele subdomeniului, de exemplu cloud"), "")
			return
		}
		o.Host, o.New = subName(r.FormValue("name"), parent), true
	}
	s.long(w, r, to, "Instalare pe "+o.Host, site.ID, func(ctx context.Context) longDone {
		in, err := s.Sites.Install(ctx, site.ID, o)
		if in.Site == nil {
			return longDone{to, "", err}
		}
		if in.Host != "" && in.Host != site.Domain && o.Kind != "laravel" { // only a directory for files
			return longDone{hostPage(site, in.Host, "overview"), "Subdomeniu creat: " + in.Host + ". Urcă fișierele în public_html/" + in.Host, err}
		}
		msg := o.Host + " e gata"
		switch {
		case sites.IsCloud(in.Site):
			msg = "Completează setările de mai jos, apoi apasă Instalează"
		case o.Kind == "laravel" || o.Kind == "cms":
			msg = "Instalarea a pornit pe " + o.Host
		}
		to := appPage(in.Site, o.Kind)
		if in.Host != "" && o.Kind == "laravel" {
			to += "?host=" + url.QueryEscape(in.Host)
		}
		return longDone{to, msg, err}
	})
}
