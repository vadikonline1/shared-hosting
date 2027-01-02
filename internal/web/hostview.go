package web

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// hostView is the domain that a site page is about: the site's own, or the
// one named by ?host=. Its header and menu show only what belongs to it.
type hostView struct {
	sites.HostApps
	Site     *store.Site
	Label    string // what runs on it
	Icon     string
	CanGit   bool // a deploy can write in its directory
	Terminal bool
	Family   []hostLink
}

// hostLink is a domain in the list that switches between them.
type hostLink struct {
	Host    string
	URL     string
	Current bool
}

// To is the address of a page of this domain: "#git", "/files", "/logs".
func (h *hostView) To(page string) template.URL {
	sub, hash, tab := strings.Cut(page, "#")
	u := fmt.Sprintf("/sites/%d%s", h.Site.ID, sub)
	if h.ID != 0 {
		q := url.Values{"host": {h.Host}}
		if sub == "/files" {
			q = url.Values{"p": {h.Dir}}
		}
		u += "?" + q.Encode()
	}
	if tab {
		u += "#" + hash
	}
	return template.URL(u)
}

// hostPage is the address of a tab of a domain. It names the site's own domain
// too, so that the page which sent the form does not choose another.
func hostPage(site *store.Site, host, tab string) string {
	return fmt.Sprintf("/sites/%d?host=%s#%s", site.ID, url.QueryEscape(host), tab)
}

// askedHost is the domain that a request names. In the file manager it is the
// one whose directory is open.
func (s *Server) askedHost(r *http.Request, site *store.Site) string {
	q := r.URL.Query()
	if strings.HasPrefix(r.URL.Path, fmt.Sprintf("/sites/%d/files", site.ID)) {
		return s.Sites.HostOfPath(site, q.Get("p"))
	}
	return q.Get("host")
}

func (s *Server) hostView(r *http.Request, site *store.Site, name string) *hostView {
	h := &hostView{HostApps: s.Sites.HostApps(site, name), Site: site, Terminal: s.terminalOff(site) == ""}
	h.CanGit = s.Sites.Git != nil && site.Kind != "proxy" && (h.App || slices.Contains(s.Sites.GitTargets(site), h.Dir))
	switch {
	case h.Docker && !h.PHP && site.Kind == "php":
		h.Label, h.Icon = "Docker", "box"
	case h.WordPress:
		h.Label, h.Icon = "WordPress · PHP "+site.PHPVersion, "cms"
	case h.Laravel:
		h.Label, h.Icon = "Laravel · PHP "+site.PHPVersion, "layers"
	case site.Kind == "php":
		h.Label, h.Icon = "PHP "+site.PHPVersion, "code"
	default:
		h.Label, h.Icon = "HTML static", "file-text"
	}
	u := user(r)
	all, _ := s.Store.AllSiteHosts()
	for _, x := range s.Sites.Family(site) {
		if u == nil || !u.IsAdmin() && !s.Store.CanAccess(u.ID, x.ID) {
			continue
		}
		at := fmt.Sprintf("/sites/%d", x.ID)
		home := at
		if x.CMS == "opencloud" {
			home += "/opencloud"
		}
		h.Family = append(h.Family, hostLink{x.Domain, home, x.ID == site.ID && h.ID == 0})
		for _, y := range all[x.ID] {
			h.Family = append(h.Family, hostLink{y.Host, at + "?host=" + url.QueryEscape(y.Host), x.ID == site.ID && y.ID == h.ID})
		}
	}
	if len(h.Family) > 2 {
		rest := h.Family[1:]
		slices.SortStableFunc(rest, func(a, b hostLink) int { return strings.Compare(a.Host, b.Host) })
	}
	return h
}

var sitePathRe = regexp.MustCompile(`^/sites/\d+`)

// keepHost returns from a form to the domain whose page sent it.
func keepHost(r *http.Request, to string) string {
	ref, err := url.Parse(r.Referer())
	if err != nil {
		return to
	}
	u, err := url.Parse(to)
	if err != nil {
		return to
	}
	host, at := ref.Query().Get("host"), sitePathRe.FindString(u.Path)
	if host == "" || at == "" || at != sitePathRe.FindString(ref.Path) || at != sitePathRe.FindString(r.URL.Path) ||
		strings.HasPrefix(u.Path, at+"/files") || u.Query().Has("host") {
		return to
	}
	q := u.Query()
	q.Set("host", host)
	u.RawQuery = q.Encode()
	return u.String()
}

// onlyHost leaves on a domain's page what belongs to it. The page of the
// site's own domain also manages the others, except for what runs on them.
func (s *Server) onlyHost(h *hostView, data map[string]any) {
	other := func(v sites.DockerView) bool { return v.HostID != h.ID }
	data["Docker"] = slices.DeleteFunc(data["Docker"].([]sites.DockerView), other)
	data["LaravelFound"] = s.Sites.LaravelFound(h.Site) // news of every domain, with links to their pages
	if _, ok := data["GitTarget"]; !ok {
		data["GitTarget"] = h.Dir
	}
	hosts := data["Hosts"].([]sites.HostInfo)
	data["Shown"] = hosts
	if h.ID == 0 {
		return
	}
	data["DockerFound"] = slices.DeleteFunc(data["DockerFound"].([]sites.DockerView), other)
	data["LaravelFound"] = slices.DeleteFunc(data["LaravelFound"].([]string), func(n string) bool { return n != h.Host })
	data["Shown"] = slices.DeleteFunc(slices.Clone(hosts), func(x sites.HostInfo) bool { return x.ID != h.ID })
	data["EmptyHosts"] = slices.DeleteFunc(data["EmptyHosts"].([]sites.EmptyHost), func(x sites.EmptyHost) bool { return x.ID != h.ID })
	used := data["DBHosts"].(map[int64][]string)
	data["DBs"] = slices.DeleteFunc(data["DBs"].([]store.Database), func(d store.Database) bool {
		return len(used[d.ID]) > 0 && !slices.Contains(used[d.ID], h.Host)
	})
}
