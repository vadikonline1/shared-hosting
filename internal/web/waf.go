package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/waf"
)

// wafModeName is a mode in words.
func wafModeName(mode string) string {
	switch mode {
	case waf.Block:
		return "blochează atacurile"
	case waf.Monitor:
		return "doar înregistrează atacurile"
	}
	return "e oprit"
}

type wafSumView struct {
	store.WAFSum
	Name string
}

type wafEventView struct {
	store.WAFEvent
	KindName, Where, Domain string
	SiteID                  int64 // 0 = cannot be let through from here
	Allowed                 bool
}

type wafSkipView struct {
	Name, Path, Skip string
	Rule             int
}

// wafData is the web filter of a site (nil = the whole server) for its page.
func (s *Server) wafData(site *store.Site, data map[string]any) {
	on := s.Sites.WAFOn()
	data["WAFOn"] = on
	if !on {
		return
	}
	data["WAFMode"], data["WAFServer"] = s.Sites.WAFDefault(), wafModeName(s.Sites.WAFDefault())
	data["WAFKinds"], data["WAFVersion"] = waf.Kinds, waf.Version
	slug, bySlug := "", map[string]store.Site{}
	if site != nil {
		slug = site.Slug
		bySlug[slug] = *site
		var skips []wafSkipView
		for _, k := range waf.ParseSkips(site.WAFSkip) {
			skips = append(skips, wafSkipView{Name: waf.RuleName(k.Rule), Rule: k.Rule, Path: k.Path, Skip: k.String()})
		}
		data["WAFSkips"] = skips
	} else if all, err := s.Store.Sites(); err == nil {
		for _, x := range all {
			bySlug[x.Slug] = x
		}
	}
	sums, _ := s.Store.WAFSums(slug, time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -6))
	var sv []wafSumView
	for _, x := range sums {
		sv = append(sv, wafSumView{x, waf.KindName(x.Kind)})
	}
	events, _ := s.Store.WAFEvents(slug, 100)
	var ev []wafEventView
	for _, x := range events {
		v := wafEventView{WAFEvent: x, KindName: waf.KindName(x.Kind)}
		var rules []waf.Rule
		_ = json.Unmarshal([]byte(x.Rules), &rules)
		of, ok := bySlug[x.Site]
		skips := waf.ParseSkips(of.WAFSkip)
		v.Allowed = ok && len(rules) > 0
		var where, ids []string
		for _, q := range rules {
			if w := waf.WhereName(q.Where); w != "" && !slices.Contains(where, w) {
				where = append(where, w)
			}
			ids = append(ids, strconv.Itoa(q.ID))
			if k, err := waf.NewSkip(q.ID, x.Path); err != nil || !slices.Contains(skips, k) {
				v.Allowed = false
			}
		}
		if len(ids) > 5 {
			ids = append(ids[:5], "…")
		}
		v.Where = "regula " + strings.Join(ids, ", ")
		if len(where) > 0 {
			v.Where = "în " + strings.Join(where[:min(3, len(where))], ", ") + " · " + v.Where
		}
		if ok {
			v.SiteID = of.ID
		}
		if site == nil {
			v.Domain = of.Domain
		}
		ev = append(ev, v)
	}
	data["WAFSums"], data["WAFEvents"] = sv, ev
}

// siteWAFSave changes a site's mode.
func (s *Server) siteWAFSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	mode := r.FormValue("mode")
	msg := "Site-ul urmează alegerea serverului"
	if mode != "" {
		msg = "Pe acest site, filtrul web " + wafModeName(mode)
	}
	back(w, r, fmt.Sprintf("/sites/%d#waf", site.ID), s.Sites.SetSiteWAF(site.ID, mode), msg)
}

// siteWAFAllow makes an exception from a request stopped by mistake.
func (s *Server) siteWAFAllow(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("event"), 10, 64)
	added, err := s.Sites.WAFAllow(site, id)
	msg := "Excepția exista deja"
	if len(added) > 0 {
		msg = "Cererile de acest fel sunt permise acum"
	}
	back(w, r, fmt.Sprintf("/sites/%d#waf", site.ID), err, msg)
}

// siteWAFForget removes an exception.
func (s *Server) siteWAFForget(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	back(w, r, fmt.Sprintf("/sites/%d#waf", site.ID), s.Sites.WAFForget(site, r.FormValue("skip")), "Excepția a fost scoasă")
}
