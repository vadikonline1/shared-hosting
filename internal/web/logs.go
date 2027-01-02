package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	ID, Title, Icon string
	Path            string // shown to the user
	File            string // for the download, "" = nothing to download
	Slow            bool   // asked from Docker: the page asks for it less often
	sitelogs.Chunk

	// read returns the last n lines, or what was added after pos.
	read func(pos string, n int) sitelogs.Chunk
}

// logCards are the logs of one domain of a site, not read yet. d is nil when
// the site has no logs directory.
func (s *Server) logCards(r *http.Request, site *store.Site, host, prefix string, d *sitelogs.Dir) []logCard {
	ctx := r.Context()
	var cards []logCard
	// Docker has no position to continue from: unchanged text is not sent again.
	fromDocker := func(get func(n int) (string, error)) func(string, int) sitelogs.Chunk {
		return func(pos string, n int) sitelogs.Chunk {
			out, err := get(n)
			if err != nil {
				out = "eroare: " + err.Error()
			}
			text := strings.Join(sitelogs.Clip(out, n), "\n")
			h := sha256.Sum256([]byte(text))
			c := sitelogs.Chunk{Pos: hex.EncodeToString(h[:8])}
			if c.Pos != pos {
				c.Text, c.Reset = text, true
			}
			return c
		}
	}
	app := logCard{ID: "app", Title: "Aplicație", Icon: "box", File: "app"}
	if p := s.Sites.PythonLogPath(site); p != "" {
		app.read = func(pos string, n int) sitelogs.Chunk { return sitelogs.FollowFile(p, pos, n) }
		cards = append(cards, app)
	} else if site.IsApp() {
		app.Slow = true
		app.read = fromDocker(func(n int) (string, error) { return s.Sites.AppLogs(ctx, site, n) })
		cards = append(cards, app)
	} else if site.IsNative() {
		app.read = func(string, int) sitelogs.Chunk { return sitelogs.Chunk{} }
		cards = append(cards, app)
	}
	for _, v := range s.Sites.DockerViews(ctx, site, false) {
		if v.Host != host || v.Mode == sites.ModeWebsite || v.Build == "" {
			continue
		}
		cards = append(cards, logCard{ID: "docker", Title: "Docker", Icon: "box", Slow: true,
			read: fromDocker(func(n int) (string, error) { return s.Sites.DockerLogs(ctx, site, &v.DomainDocker, n) })})
	}
	file := func(id, title, icon, name string) {
		cards = append(cards, logCard{ID: id, Title: title, Icon: icon, Path: "logs/" + name, File: name,
			read: func(pos string, n int) sitelogs.Chunk {
				if d == nil {
					return sitelogs.Chunk{}
				}
				return d.Follow(name, pos, n)
			}})
	}
	if site.Kind == "php" {
		file("php", "Erori PHP", "alert", "php-error.log")
	}
	file("error", "Erori web server", "alert", prefix+"error.log")
	file("cron", "Cron", "clock", "cron.log")
	file("access", "Acces", "activity", prefix+"access.log")
	return cards
}

// logsOf reads what the page and its live updates have in common.
func (s *Server) logsOf(r *http.Request, site *store.Site) (hosts []store.SiteHost, host, prefix string, n int) {
	hosts, _ = s.Store.SiteHosts(site.ID)
	host = site.Domain
	for _, h := range hosts {
		if h.Host == r.URL.Query().Get("host") {
			host, prefix = h.Host, h.Host+"-" // ols.Site.LogPrefix
		}
	}
	n, _ = strconv.Atoi(r.URL.Query().Get("n"))
	if !slices.Contains(logLines, n) {
		n = logLines[0]
	}
	return hosts, host, prefix, n
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	hosts, host, prefix, n := s.logsOf(r, site)
	d, err := sitelogs.Open(s.Sites.OLS.SiteRoot(site.Domain))
	if err != nil {
		d = nil
	} else {
		defer d.Close()
	}
	cards := s.logCards(r, site, host, prefix, d)
	for i := range cards {
		cards[i].Chunk = cards[i].read("", n)
	}
	var archives []sitelogs.File
	if d != nil {
		_, old, _ := d.List()
		for _, f := range old {
			if slices.ContainsFunc(cards, func(c logCard) bool { return c.File == f.Base }) {
				archives = append(archives, f)
			}
		}
	}
	more := max(len(archives)-logArchivesMax, 0)
	s.render(w, r, "logs", site.Domain+" · loguri", map[string]any{
		"Site": site, "Hosts": hosts, "Host": host, "N": n, "Lines": logLines, "Cards": cards,
		"Archives": archives[:len(archives)-more], "More": more,
	}, "", "")
}

// logsLive answers the open page with the lines added to the logs it names,
// each with the position it has reached: ?access=<pos>&error=<pos>.
func (s *Server) logsLive(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	_, host, prefix, n := s.logsOf(r, site)
	d, err := sitelogs.Open(s.Sites.OLS.SiteRoot(site.Domain))
	if err != nil {
		d = nil
	} else {
		defer d.Close()
	}
	type live struct {
		sitelogs.Chunk
		Size string `json:"size,omitempty"`
	}
	out := map[string]live{}
	q := r.URL.Query()
	for _, c := range s.logCards(r, site, host, prefix, d) {
		if !q.Has(c.ID) {
			continue
		}
		l := live{Chunk: c.read(q.Get(c.ID), n)}
		if c.Path != "" && l.Chunk.Size > 0 {
			l.Size = humanSize(l.Chunk.Size)
		}
		out[c.ID] = l
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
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
