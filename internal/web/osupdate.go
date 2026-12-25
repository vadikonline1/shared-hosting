package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/osupdate"
)

var hours = func() (h []int) {
	for i := range 24 {
		h = append(h, i)
	}
	return h
}()

func (s *Server) saveSystem(w http.ResponseWriter, r *http.Request) {
	hour, err := strconv.Atoi(r.FormValue("hour"))
	if err != nil {
		err = errors.New("oră invalidă")
	} else {
		err = s.OS.Save(osupdate.Settings{On: r.FormValue("on") == "1", Hour: hour, Reboot: r.FormValue("reboot") == "1"})
	}
	back(w, r, "/settings#system", err, "Setările au fost salvate")
}

// systemOp asks root (hpanel-os-update.path) for an update or a restart.
func (s *Server) systemOp(w http.ResponseWriter, r *http.Request) {
	st, ok := s.OS.ReadState()
	op, msg := r.PathValue("op"), ""
	var err error
	switch {
	case op != osupdate.Install && op != osupdate.Reboot:
		http.NotFound(w, r)
		return
	case !ok:
		err = errors.New("serviciul de actualizare a sistemului nu a pornit încă")
	case st.Running:
		err = errors.New("o actualizare rulează deja")
	case op == osupdate.Install:
		msg = "Actualizarea a pornit și durează câteva minute; panelul se poate întrerupe scurt"
	default:
		msg = "Serverul repornește. Panelul revine în câteva minute"
	}
	if err == nil {
		err = s.OS.Ask(op, time.Now())
	}
	back(w, r, "/settings#system", err, msg)
}
