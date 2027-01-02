package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
	"github.com/vadikonline1/shared-hosting/internal/vulnscan"
)

type vulnHistory struct {
	store.VulnBlock
	Domain string
}

// vulnsPage shows the known vulnerabilities of the user's sites.
func (s *Server) vulnsPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.Sites.Vulns()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	mine, err := s.visibleSites(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	names := map[int64]string{}
	for _, st := range mine {
		names[st.ID] = st.Domain
	}
	list = slices.DeleteFunc(list, func(v sites.SiteVulns) bool { return names[v.Site.ID] == "" })
	rank := func(v sites.SiteVulns) int {
		switch {
		case v.Block != nil:
			return 10
		case len(v.Open) > 0:
			return 1 + vulnscan.Rank(v.Open[0].Severity())
		case v.Checkable():
			return 1
		}
		return 0
	}
	slices.SortStableFunc(list, func(a, b sites.SiteVulns) int { return rank(b) - rank(a) })
	var blocked, serious, other int
	for _, v := range list {
		if v.Block != nil {
			blocked++
		}
		for _, f := range v.Open {
			if vulnscan.Rank(f.Severity()) >= vulnscan.Rank(vulnscan.High) {
				serious++
			} else {
				other++
			}
		}
	}
	blocks, _ := s.Store.VulnBlocks(500)
	var history []vulnHistory
	for _, b := range blocks {
		if names[b.SiteID] != "" && len(history) < 30 {
			history = append(history, vulnHistory{b, names[b.SiteID]})
		}
	}
	s.render(w, r, "vulns", "Vulnerabilități", map[string]any{
		"Sites": list, "Blocked": blocked, "Serious": serious, "Other": other, "History": history,
		"Hour": s.Sites.VulnHour(), "Hours": sites.VulnHours, "Pause": s.Sites.VulnPause(), "On": s.Sites.VulnSources != nil, "Days": s.Sites.VulnDays(), "DayChoices": []int{0, 1, 2, 3, 5, 7},
	}, "", "")
}

// inBackground runs f, which goes on when the browser leaves or the proxy gives
// up waiting. It reports false when f did not end in time.
func inBackground(r *http.Request, f func(context.Context) error) (error, bool) {
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Hour)
		defer cancel()
		done <- f(ctx)
	}()
	select {
	case err := <-done:
		return err, true
	case <-time.After(25 * time.Second):
		return nil, false
	}
}

const vulnRunning = "Verificarea continuă în fundal; reîncarcă pagina peste puțin timp"

func (s *Server) vulnScanAll(w http.ResponseWriter, r *http.Request) {
	err, ended := inBackground(r, func(ctx context.Context) error { return s.Sites.ScanVulns(ctx, 0) })
	msg := "Toate site-urile au fost verificate"
	if !ended {
		msg = vulnRunning
	}
	back(w, r, "/vulns", err, msg)
}

func (s *Server) vulnSettings(w http.ResponseWriter, r *http.Request) {
	hour, err := strconv.Atoi(r.FormValue("hour"))
	if err != nil {
		err = errors.New("oră invalidă")
	} else {
		err = s.Sites.SetVulnSettings(hour, r.FormValue("pause") == "1")
		if v := r.FormValue("days"); err == nil && v != "" {
			var n int
			if n, err = strconv.Atoi(v); err == nil {
				err = s.Sites.SetVulnDays(n)
			}
		}
	}
	back(w, r, "/vulns", err, "Setările scanerului au fost salvate")
}

// vulnOp is what can be done about one site's vulnerabilities.
func (s *Server) vulnOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	by := user(r).Name
	note := truncate(strings.TrimSpace(r.FormValue("note")), 300)
	to := fmt.Sprintf("/vulns#site-%d", site.ID)
	op := r.PathValue("op")
	if (op == "release" || op == "reopen" || op == "accept" || op == "unaccept") && !user(r).IsAdmin() {
		http.Error(w, "acces permis doar administratorilor", http.StatusForbidden)
		return
	}
	var err error
	msg, ended := "", true
	switch op {
	case "scan":
		msg = site.Domain + " a fost verificat"
		err, ended = inBackground(r, func(ctx context.Context) error { return s.Sites.ScanVulns(ctx, site.ID) })
	case "confirm":
		msg = "Problema e rezolvată: " + site.Domain + " nu mai e blocat"
		err, ended = inBackground(r, func(ctx context.Context) error { return s.Sites.ConfirmVulnFix(ctx, site.ID, by) })
	case "release":
		err, msg = s.Sites.ReleaseVulnBlock(context.WithoutCancel(r.Context()), site.ID, by, note), site.Domain+" nu mai e blocat; riscul a fost acceptat"
	case "reopen":
		err, msg = s.Sites.ReopenVulnBlock(context.WithoutCancel(r.Context()), site.ID), site.Domain+" are din nou 7 zile pentru actualizare"
	case "accept":
		err, msg = s.Sites.AcceptVulns(site.ID, r.FormValue("component"), by, note), "Riscul a fost acceptat; vulnerabilitățile noi se anunță în continuare"
	case "unaccept":
		err, msg = s.Store.UnacceptVulns(site.ID, r.FormValue("component")), "Vulnerabilitățile se anunță din nou"
	default:
		http.NotFound(w, r)
		return
	}
	if !ended {
		msg = vulnRunning
	}
	back(w, r, to, err, msg)
}

// vulnEco says what kind of component it is.
func vulnEco(eco string) string {
	switch eco {
	case vulnscan.EcoWP:
		return "platformă"
	case vulnscan.EcoPlugin:
		return "plugin WordPress"
	case vulnscan.EcoTheme:
		return "temă WordPress"
	case vulnscan.EcoPHP:
		return "PHP (Composer)"
	case vulnscan.EcoPyPI:
		return "Python"
	case vulnscan.EcoCrates:
		return "Rust"
	case vulnscan.EcoRuntime:
		return "limbaj"
	}
	return eco
}
