package web

import (
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sitelogs"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// logLines are the choices for how much of each log the page shows. The rest
// is only downloaded, so opening the page costs the same for any log size.
var logLines = []int{100, 300, 500}

// logArchivesMax is the most archives listed; the others are in Fișiere.
const logArchivesMax = 100

// logCard is one log on the page.
type logCard struct {
	Title, Icon, Text string
	Path              string // shown to the user
	File              string // for the download, "" = nothing to download
	Size              int64  // -1 = not known
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	hosts, _ := s.Store.SiteHosts(site.ID)
	host, prefix := site.Domain, ""
	for _, h := range hosts {
		if h.Host == r.URL.Query().Get("host") {
			host, prefix = h.Host, h.Host+"-" // ols.Site.LogPrefix
		}
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if !slices.Contains(logLines, n) {
		n = logLines[0]
	}
	var cards []logCard
	if c, ok := s.appLog(r, site, n); ok {
		cards = append(cards, c)
	}
	for _, v := range s.Sites.DockerViews(r.Context(), site, false) {
		if v.Host != host || v.Mode == sites.ModeWebsite || v.Build == "" {
			continue
		}
		out, err := s.Sites.DockerLogs(r.Context(), site, &v.DomainDocker, n)
		if err != nil {
			out = "eroare: " + err.Error()
		}
		cards = append(cards, logCard{Title: "Docker", Icon: "box", Text: strings.Join(sitelogs.Clip(out, n), "\n")})
	}
	web := []logCard{
		{Title: "Erori web server", Icon: "alert", Path: prefix + "error.log"},
		{Title: "Cron", Icon: "clock", Path: "cron.log"},
		{Title: "Acces", Icon: "activity", Path: prefix + "access.log"},
	}
	if site.Kind == "php" {
		web = slices.Insert(web, 0, logCard{Title: "Erori PHP", Icon: "alert", Path: "php-error.log"})
	}
	var archives []sitelogs.File
	if d, err := sitelogs.Open(s.Sites.OLS.SiteRoot(site.Domain)); err == nil {
		defer d.Close()
		live, old, _ := d.List()
		for i := range web {
			c := &web[i]
			for _, f := range live {
				if f.Name == c.Path && f.Size > 0 {
					c.File, c.Size = f.Name, f.Size
				}
			}
			c.Text = d.Tail(c.Path, n, old)
		}
		for _, f := range old {
			if slices.ContainsFunc(web, func(c logCard) bool { return c.Path == f.Base }) {
				archives = append(archives, f)
			}
		}
	}
	for _, c := range web {
		c.Path = "logs/" + c.Path
		cards = append(cards, c)
	}
	more := max(len(archives)-logArchivesMax, 0)
	s.render(w, r, "logs", site.Domain+" · loguri", map[string]any{
		"Site": site, "Hosts": hosts, "Host": host, "N": n, "Lines": logLines, "Cards": cards,
		"Archives": archives[:len(archives)-more], "More": more,
	}, "", "")
}

// appLog is the output of the site's own application.
func (s *Server) appLog(r *http.Request, site *store.Site, n int) (logCard, bool) {
	c := logCard{Title: "Aplicație", Icon: "box", File: "app", Size: -1}
	if p := s.Sites.PythonLogPath(site); p != "" {
		c.Text = sitelogs.TailFile(p, n)
		return c, true
	}
	if !site.IsApp() {
		return c, site.IsNative()
	}
	out, err := s.Sites.AppLogs(r.Context(), site, n)
	if err != nil {
		out, c.File = "eroare: "+err.Error(), ""
	}
	c.Text = strings.Join(sitelogs.Clip(out, n), "\n")
	return c, true
}

// logDownload sends a whole log or archive, piece by piece.
func (s *Server) logDownload(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	attach := func(name string, size int64) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
		w.Header().Set("Cache-Control", "no-store")
		if size >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		}
	}
	name := r.URL.Query().Get("f")
	if name == "app" {
		file := site.Domain + "-app-" + time.Now().Format("2006-01-02-1504") + ".log"
		if p := s.Sites.PythonLogPath(site); p != "" {
			f, err := sitelogs.OpenWithOld(p)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			attach(file, -1)
			_, _ = io.Copy(w, f)
			return
		}
		if !site.IsApp() {
			http.NotFound(w, r)
			return
		}
		attach(file, -1)
		if err := s.Sites.CopyAppLogs(r.Context(), site, w); err != nil {
			_, _ = io.WriteString(w, "\neroare: "+err.Error()+"\n")
		}
		return
	}
	d, err := sitelogs.Open(s.Sites.OLS.SiteRoot(site.Domain))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer d.Close()
	f, size, plain, err := d.Get(path.Base(name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	attach(site.Domain+"-"+plain, size)
	_, _ = io.Copy(w, f)
}
