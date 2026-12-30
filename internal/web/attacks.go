package web

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/shield"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// attackView is an attack as the pages show it.
type attackView struct {
	store.SiteAttack
	Site store.Site
}

// Advice is what a flood needs beyond blocking addresses.
func (a attackView) Advice() string { return shield.AttackAdvice(a.SiteAttack, a.Site.CFProxied) }

// attacksOf keeps the attacks on the sites a user may see.
func (s *Server) attacksOf(u *store.User, list []store.SiteAttack) []attackView {
	sites := map[int64]*store.Site{}
	var out []attackView
	for _, a := range list {
		site, seen := sites[a.SiteID]
		if !seen {
			if u.IsAdmin() || s.Store.CanAccess(u.ID, a.SiteID) {
				site, _ = s.Store.Site(a.SiteID)
			}
			sites[a.SiteID] = site
		}
		if site != nil {
			out = append(out, attackView{a, *site})
		}
	}
	return out
}

// attacksNow are the big attacks going on, for the banner on every page.
func (s *Server) attacksNow(u *store.User) []attackView {
	if s.Shield == nil {
		return nil
	}
	list, err := s.Store.ActiveAttacks()
	if err != nil {
		log.Printf("atacuri: %v", err)
	}
	var big []store.SiteAttack
	for _, a := range list {
		if a.Big {
			big = append(big, a)
		}
	}
	return s.attacksOf(u, big)
}

func (s *Server) attacksPage(w http.ResponseWriter, r *http.Request) {
	if s.Shield == nil {
		http.NotFound(w, r)
		return
	}
	u := user(r)
	data := map[string]any{"Set": s.Shield.Settings(), "MinFlood": shield.MinSiteFlood, "MaxFlood": shield.MaxSiteFlood}
	var id int64
	if q := r.URL.Query().Get("site"); q != "" {
		id, _ = strconv.ParseInt(q, 10, 64)
		site, err := s.Store.Site(id)
		if err != nil || !u.IsAdmin() && !s.Store.CanAccess(u.ID, id) {
			http.NotFound(w, r)
			return
		}
		data["Site"] = site
	}
	active, err := s.Store.ActiveAttacks()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	all, err := s.Store.Attacks(id, 5000)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var now, past []attackView
	for _, a := range s.attacksOf(u, active) {
		if id == 0 || a.SiteID == id {
			now = append(now, a)
		}
	}
	week, blocked, since := 0, 0, timeNow().AddDate(0, 0, -7)
	for _, a := range s.attacksOf(u, all) {
		if !a.Last.Before(since) {
			week++
			blocked += a.Blocked
		}
		if !a.Active() && len(past) < 100 {
			past = append(past, a)
		}
	}
	data["Now"], data["Past"], data["Week"], data["Blocked"] = now, past, week, blocked
	tg := TelegramFrom(s.Store)
	data["Telegram"], data["Told"] = tg.On(), s.hasChannel(u)
	s.render(w, r, "attacks", "Atacuri", data, "", "")
}

// attackSettings chooses which attacks are announced.
func (s *Server) attackSettings(w http.ResponseWriter, r *http.Request) {
	if s.Shield == nil {
		http.NotFound(w, r)
		return
	}
	set := s.Shield.Settings()
	n, err := strconv.Atoi(r.FormValue("flood"))
	msg, ok := map[string]string{
		shield.AlertBig: "Vei fi anunțat la atacurile mari",
		shield.AlertAll: "Vei fi anunțat la orice atac",
		shield.AlertOff: "Notificările despre atacuri sunt oprite",
	}[r.FormValue("alert")]
	switch {
	case err != nil || n < shield.MinSiteFlood || n > shield.MaxSiteFlood:
		err = fmt.Errorf("prag de trafic: un număr între %d și %d", shield.MinSiteFlood, shield.MaxSiteFlood)
	case !ok:
		err = fmt.Errorf("alegere invalidă")
	default:
		set.SiteAlert, set.SiteFlood = r.FormValue("alert"), n
		err = s.Shield.SaveSettings(set)
	}
	back(w, r, "/attacks", err, msg)
}

// Lasted is how long the attack took, or has been going on.
func (a attackView) Lasted() string {
	end := a.Ended
	if a.Active() {
		end = timeNow()
	}
	d := end.Sub(a.Started).Round(time.Minute)
	switch {
	case d < time.Minute:
		return "sub un minut"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d zile", int(d.Hours())/24)
}
