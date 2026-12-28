package web

import (
	"fmt"
	"net/http"

	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// secretsData is the "Secrete" tab of a site.
func (s *Server) secretsData(site *store.Site, data map[string]any) {
	data["PrivateDir"] = files.PrivateDir
	data["MovedDir"] = files.MovedDir
	data["PrivateMount"] = sites.PrivateMount
	data["SecretsPublic"] = s.Sites.ServesPublic(site)
	data["Secrets"] = s.Sites.Secrets(site)
}

func (s *Server) secretsOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	var err error
	var msg string
	switch op := r.PathValue("op"); op {
	case "auto":
		on := r.FormValue("on") == "1"
		err = s.Sites.SetSecretsAuto(site.ID, on)
		msg = "Mutarea automată e oprită pentru acest site"
		if on {
			msg = "Mutarea automată e pornită"
		}
	case "scan":
		var moved []files.Moved
		moved, err = s.Sites.SweepSecrets(site.ID)
		msg = "Niciun fișier secret în public_html"
		if len(moved) > 0 {
			msg = fmt.Sprintf("%d fișier(e) mutate în private_html", len(moved))
		}
	case "unmove", "relink", "protect", "forget":
		err = s.Sites.SecretAction(site.ID, r.FormValue("path"), op)
		msg = map[string]string{
			"unmove":  "Fișierul e din nou în public_html și rămâne acolo",
			"relink":  "Legătura din public_html a fost refăcută",
			"protect": "Fișierul e din nou protejat",
			"forget":  "Scos din listă",
		}[op]
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, fmt.Sprintf("/sites/%d#secrets", site.ID), err, msg)
}
