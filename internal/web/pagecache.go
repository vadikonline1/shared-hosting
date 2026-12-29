package web

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/pagecache"
	"github.com/vadikonline1/shared-hosting/internal/sites"
)

// pageCacheSave saves a site's page cache settings.
func (s *Server) pageCacheSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	ttl, _ := strconv.Atoi(r.FormValue("ttl"))
	c := pagecache.Config{On: r.FormValue("on") == "1", TTL: ttl, Cookies: pagecache.Lines(r.FormValue("cookies"))}
	for _, p := range pagecache.Lines(r.FormValue("exclude")) {
		if p = pagecache.CleanPath(p); p != "" {
			c.Exclude = append(c.Exclude, p)
		}
	}
	msg := "Cache-ul de pagini e pornit. Paginile se păstrează pe măsură ce sunt vizitate."
	if !c.On {
		msg = "Cache-ul de pagini e oprit și golit"
	}
	back(w, r, fmt.Sprintf("/sites/%d#speed", site.ID), s.Sites.SetPageCache(site.ID, c), msg)
}

// pageCacheOp empties a site's cache or measures a page.
func (s *Server) pageCacheOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	to := fmt.Sprintf("/sites/%d#speed", site.ID)
	switch r.PathValue("op") {
	case "purge":
		back(w, r, to, s.Sites.PurgePageCache(ctx, site), "Cache-ul de pagini a fost golit")
	case "measure":
		sp, err := s.Sites.MeasurePage(ctx, site.ID, r.FormValue("path"))
		back(w, r, to, err, speedText(sp, pagecache.Parse(site.PageCache).On))
	default:
		http.NotFound(w, r)
	}
}

func speedText(sp sites.Speed, on bool) string {
	made := "Pagina e făcută de PHP în " + millis(sp.Made)
	switch {
	case sp.Static:
		return "E un fișier, trimis direct de serverul web în " + millis(sp.Made) + ". PHP nu e folosit, deci nu are nevoie de cache."
	case !on:
		return made + ". Cu cache-ul pornit ar pleca direct din serverul web."
	case !sp.Hit:
		return made + ". Nu se păstrează în cache: " + sp.Why + "."
	}
	s := made + "; din cache pleacă în " + millis(sp.Kept)
	if n := sp.Times(); n > 1 {
		of := ""
		if n%100 == 0 || n%100 >= 20 {
			of = "de "
		}
		s += fmt.Sprintf(", de %d %sori mai repede", n, of)
	}
	return s + "."
}

func millis(d time.Duration) string {
	ms := float64(d.Microseconds()) / 1000
	if ms >= 10 {
		return fmt.Sprintf("%.0f ms", ms)
	}
	return strings.Replace(fmt.Sprintf("%.1f ms", ms), ".", ",", 1)
}

// pageCacheDefaults: whether new WordPress sites start with the cache on.
func (s *Server) pageCacheDefaults(w http.ResponseWriter, r *http.Request) {
	v := "off"
	if r.FormValue("wp") == "1" {
		v = ""
	}
	back(w, r, "/settings#php", s.Store.SetSetting(sites.SettingPageCacheWP, v), "Setarea a fost salvată")
}

// pageCachePurge answers the web server, for a purge the panel just asked
// for, with the order to empty the cache of the site it asks for.
func (s *Server) pageCachePurge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.Sites.CachePurgeAnswer(r.PathValue("token")) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-LiteSpeed-Purge", "*")
	fmt.Fprintln(w, "ok")
}
