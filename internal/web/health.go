package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/health"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// visibleHealth lists the domains the user may see, the broken ones first.
func (s *Server) visibleHealth(r *http.Request) ([]sites.HealthHost, error) {
	list, err := s.Sites.HealthHosts()
	if err != nil {
		return nil, err
	}
	mine, err := s.visibleSites(r)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(h sites.HealthHost) bool {
		return !slices.ContainsFunc(mine, func(st store.Site) bool { return st.ID == h.SiteID })
	})
	rank := func(h sites.HealthHost) int {
		switch {
		case h.Off || h.Site.Suspended:
			return 3
		case h.State == health.Down:
			return 0
		case h.State != health.OK:
			return 1
		}
		return 2
	}
	slices.SortStableFunc(list, func(a, b sites.HealthHost) int { return rank(a) - rank(b) })
	return list, nil
}

func (s *Server) healthPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.visibleHealth(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var up, down, other int
	ids := map[int64]bool{}
	for _, h := range list {
		ids[h.SiteID] = true
		switch {
		case h.Off || h.Site.Suspended:
			other++
		case h.State == health.OK:
			up++
		case h.State == health.Down:
			down++
		default:
			other++
		}
	}
	events, _ := s.Store.HealthEvents(500)
	events = slices.DeleteFunc(events, func(e store.HealthEvent) bool { return !ids[e.SiteID] })
	if len(events) > 30 {
		events = events[:30]
	}
	certs, cerr := s.Sites.WatchedCerts()
	if cerr != nil {
		log.Printf("certificate: %v", cerr)
	}
	admin := user(r).IsAdmin()
	certs = slices.DeleteFunc(certs, func(c sites.WatchedCert) bool { return !admin && !ids[c.SiteID] })
	scan := s.Sites.CertScan()
	tg := TelegramFrom(s.Store)
	s.render(w, r, "health", "Health check", map[string]any{
		"Hosts": list, "Up": up, "Down": down, "Other": other, "Events": events,
		"Every": s.Sites.HealthMinutes(), "Intervals": sites.HealthIntervals, "Telegram": tg.On(),
		"Certs": certs, "ScanOn": s.Sites.CertScanOn(), "ScanAt": scan.At, "ScanCut": scan.Truncated,
	}, "", "")
}

// healthCheck checks one domain, or all the user can see, right now.
func (s *Server) healthCheck(w http.ResponseWriter, r *http.Request) {
	list, err := s.visibleHealth(r)
	if err != nil {
		back(w, r, "/health", err, "")
		return
	}
	host := r.FormValue("host")
	list = slices.DeleteFunc(list, func(h sites.HealthHost) bool {
		return h.Off || h.Site.Suspended || host != "" && h.Host != host
	})
	if len(list) == 0 {
		back(w, r, "/health", fmt.Errorf("nu e nimic de verificat"), "")
		return
	}
	// It goes on when the browser leaves or the proxy gives up waiting.
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
		defer cancel()
		s.Sites.CheckHealth(ctx, list)
	}()
	msg := "Verificarea s-a terminat"
	select {
	case <-done:
	case <-time.After(25 * time.Second):
		msg = "Verificarea continuă în fundal; reîncarcă pagina peste puțin timp"
	}
	back(w, r, "/health", nil, msg)
}

func (s *Server) healthSettings(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("every"))
	if err == nil {
		err = s.Sites.SetHealthMinutes(n)
	}
	msg := fmt.Sprintf("Site-urile se verifică la %d min", n)
	if n == 0 {
		msg = "Verificarea automată e oprită"
	}
	back(w, r, "/health", err, msg)
}

// healthOptions changes how one domain of a site is checked.
func (s *Server) healthOptions(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	host := r.FormValue("host")
	err := s.Sites.SetHealthOptions(site.ID, host, r.FormValue("path"), r.FormValue("on") != "1")
	back(w, r, "/health", err, "Salvat pentru "+host+"; se aplică la următoarea verificare")
}

// certScan asks root to search the server's files for certificates.
func (s *Server) certScan(w http.ResponseWriter, r *http.Request) {
	err := s.Sites.RequestCertScan()
	back(w, r, "/health#certs", err, "Căutarea a pornit; reîncarcă pagina peste un minut")
}

// certMute turns the expiry notifications of one certificate off or on.
func (s *Server) certMute(w http.ResponseWriter, r *http.Request) {
	off := r.FormValue("on") != "1"
	err := s.Sites.MuteCert(r.FormValue("key"), off)
	msg := "Vei fi anunțat când se apropie expirarea"
	if off {
		msg = "Nu mai primești notificări pentru acest certificat"
	}
	back(w, r, "/health#certs", err, msg)
}
