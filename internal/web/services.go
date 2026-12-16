package web

import (
	"net/http"
	"time"
)

// SettingServicesAuto: "off" keeps every service as the admin left it;
// otherwise Docker and the mail services stop while no site uses them.
const SettingServicesAuto = "services_auto"

func (s *Server) servicesPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Available": s.Sites.Services != nil, "Auto": s.Store.Setting(SettingServicesAuto) != "off"}
	if c := s.Sites.Services; c != nil {
		states, err := c.States(r.Context())
		data["States"], data["Err"] = states, err
		data["Results"] = c.Results()
		data["Needs"] = s.Sites.ServiceNeeds()
	}
	s.render(w, r, "services", "Servicii", data, "", "")
}

func (s *Server) serviceOp(w http.ResponseWriter, r *http.Request) {
	c := s.Sites.Services
	if c == nil {
		back(w, r, "/services", errNoSystemd, "")
		return
	}
	unit, action := r.PathValue("unit"), r.PathValue("action")
	err := c.Do(unit, action)
	if err == nil {
		// Give root a moment, so the page shows the new state.
		time.Sleep(1500 * time.Millisecond)
	}
	back(w, r, "/services", err, "Cerere trimisă: "+action+" "+unit)
}

func (s *Server) servicesAuto(w http.ResponseWriter, r *http.Request) {
	v := "off"
	msg := "Oprirea automată e dezactivată"
	if r.FormValue("on") == "1" {
		v, msg = "on", "Serviciile nefolosite se opresc automat"
	}
	err := s.Store.SetSetting(SettingServicesAuto, v)
	if err == nil && v == "on" && s.Sites.Services != nil {
		err = s.Sites.Services.Reconcile(r.Context())
	}
	back(w, r, "/services", err, msg)
}

type webErr string

func (e webErr) Error() string { return string(e) }

const errNoSystemd = webErr("controlul serviciilor nu e disponibil (lipsește hpanel-services.path)")
