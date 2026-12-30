package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sites"
)

const (
	cfSettings = "/settings#cloudflare"
	// maxImport is how many domains one import page shows.
	maxImport = 10
	// cfWait is how long the browser waits for a slow job.
	cfWait = 40 * time.Second
)

// cfZonesPage lists the domains of the Cloudflare account. Setări loads it
// into its own tab, so that the page doesn't wait for Cloudflare.
func (s *Server) cfZonesPage(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), cfWait)
	defer cancel()
	list, err := s.Sites.CFZones(ctx)
	data := map[string]any{"Zones": list, "Err": err, "Max": maxImport}
	n := 0
	for _, z := range list {
		if z.Importable() {
			n++
		}
	}
	data["New"] = n
	s.render(w, r, "cfzones", "Domenii din Cloudflare", data, "", "")
}

func formZones(r *http.Request) []string {
	_ = r.ParseForm()
	var out []string
	for _, z := range r.Form["zone"] {
		if z != "" && !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	return out
}

type cfPlanView struct {
	*sites.CFPlan
	ID, Err string
}

// cfImportPage shows what the import of the chosen domains would change.
func (s *Server) cfImportPage(w http.ResponseWriter, r *http.Request) {
	ids := formZones(r)
	if len(ids) == 0 {
		back(w, r, cfSettings, errors.New("bifează domeniile pe care vrei să le imporți"), "")
		return
	}
	if len(ids) > maxImport {
		back(w, r, cfSettings, fmt.Errorf("cel mult %d domenii odată", maxImport), "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfWait)
	defer cancel()
	var plans []cfPlanView
	good := 0
	for _, id := range ids {
		p, err := s.Sites.PlanImport(ctx, id)
		v := cfPlanView{CFPlan: p, ID: id}
		if err != nil {
			v.Err = err.Error()
		} else {
			good++
		}
		plans = append(plans, v)
	}
	s.render(w, r, "cfimport", "Import din Cloudflare", map[string]any{
		"Plans": plans, "Good": good, "IP": s.Sites.PublicIP(), "MailOn": s.Sites.MailOn(),
	}, "", "")
}

// cfJob runs a job that may outlast the browser's patience.
func (s *Server) cfJob(w http.ResponseWriter, r *http.Request, what string, job func(context.Context) (string, error)) {
	type result struct {
		msg string
		err error
	}
	done := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Minute)
		defer cancel()
		msg, err := job(ctx)
		if err != nil {
			log.Printf("Cloudflare, %s: %v", what, err)
		}
		done <- result{msg, err}
	}()
	select {
	case d := <-done:
		back(w, r, cfSettings, d.err, d.msg)
	case <-time.After(cfWait):
		back(w, r, cfSettings, nil, "Durează mai mult și continuă în fundal; reîncarcă pagina peste un minut ca să vezi rezultatul")
	}
}

func (s *Server) cfImport(w http.ResponseWriter, r *http.Request) {
	ids := formZones(r)
	if len(ids) == 0 || len(ids) > maxImport {
		back(w, r, cfSettings, errors.New("alege domeniile de importat"), "")
		return
	}
	opts := map[string]sites.ImportOpts{}
	names := map[string]string{}
	for _, id := range ids {
		names[id] = r.FormValue("name_" + id)
		opts[id] = sites.ImportOpts{Kind: r.FormValue("kind_" + id), Proxied: r.FormValue("proxied_"+id) == "1",
			Subs: r.Form["sub_"+id], Mail: r.FormValue("mail_"+id) == "1", NoDNS: r.FormValue("dns_"+id) == "0"}
	}
	protect := r.FormValue("protect") == "1"
	s.cfJob(w, r, "import", func(ctx context.Context) (string, error) {
		var ok, bad []string
		for _, id := range ids {
			_, err := s.Sites.ImportZone(ctx, id, opts[id])
			if err == nil && protect && !opts[id].NoDNS && opts[id].Proxied {
				var st sites.CFProtectState
				if st, err = s.Sites.ApplyCFProtect(ctx, id); err == nil && len(st.Problems) > 0 {
					err = errors.New("importat, dar regulile: " + strings.Join(st.Problems, "; "))
				}
			}
			if err != nil {
				bad = append(bad, names[id]+": "+err.Error())
			} else {
				ok = append(ok, names[id])
			}
		}
		if len(bad) > 0 {
			msg := strings.Join(bad, ". ")
			if len(ok) > 0 {
				msg = "Importate: " + strings.Join(ok, ", ") + ". Cu probleme: " + msg
			}
			return "", errors.New(msg)
		}
		return "Importate în panel: " + strings.Join(ok, ", "), nil
	})
}

// cfBefore downloads a domain's records as they were before its import.
func (s *Server) cfBefore(w http.ResponseWriter, r *http.Request) {
	name, text := s.Sites.CFBefore(r.PathValue("zone"))
	if text == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`-dns.txt"`)
	_, _ = w.Write([]byte(text))
}

// cfProtectOp saves the choice of rules and applies it to domains.
func (s *Server) cfProtectOp(w http.ResponseWriter, r *http.Request) {
	ids := formZones(r)
	zone := r.FormValue("zone")
	op := r.PathValue("op")
	if op == "save" {
		on := func(k string) bool { return r.FormValue(k) == "1" }
		err := s.Sites.SaveCFProtect(sites.CFProtect{Attacks: on("attacks"), XMLRPC: on("xmlrpc"), Login: on("login"), Bots: on("bots"),
			RateLimit: on("ratelimit"), HTTPS: on("https"), Browser: on("browser"), Headers: on("headers"), Cache: on("cache"), Speed: on("speed"),
			CountryMode: r.FormValue("country_mode")}, r.FormValue("countries"))
		if err != nil || r.FormValue("apply") != "1" {
			back(w, r, cfSettings, err, "Alegerea a fost salvată. Se aplică pe fiecare domeniu cu butonul „Aplică”")
			return
		}
	} else if zone == "" {
		back(w, r, cfSettings, errors.New("alege un domeniu"), "")
		return
	}
	s.cfJob(w, r, "reguli", func(ctx context.Context) (string, error) {
		switch op {
		case "save":
			var err error
			if ids, err = s.Sites.CFPanelZones(ctx); err != nil {
				return "", err
			}
			if len(ids) == 0 {
				return "", errors.New("alegerea a fost salvată, dar niciun domeniu din contul Cloudflare nu e legat în panel")
			}
			fallthrough
		case "apply":
			trouble := 0
			for _, id := range ids {
				st, err := s.Sites.ApplyCFProtect(ctx, id)
				if err != nil {
					return "", err
				}
				if len(st.Problems) > 0 {
					trouble++
					if len(ids) == 1 {
						return "", errors.New(strings.Join(st.Problems, "; "))
					}
				}
			}
			if trouble > 0 {
				return "", fmt.Errorf("aplicate, dar cu probleme la %d din %d domenii; detaliile sunt în listă", trouble, len(ids))
			}
			return "Regulile sunt active în Cloudflare", nil
		case "remove":
			return "Regulile panelului au fost scoase din Cloudflare, iar setările sunt ca înainte", s.Sites.RemoveCFProtect(ctx, zone)
		case "redirect":
			st, err := s.Sites.SetCFRedirect(ctx, zone, r.FormValue("to"))
			if err == nil && len(st.Problems) > 0 {
				err = errors.New(strings.Join(st.Problems, "; "))
			}
			return "Redirecționarea a fost salvată", err
		case "attack":
			on := r.FormValue("on") == "1"
			msg := "Modul „Sub atac” e oprit"
			if on {
				msg = "Modul „Sub atac” e pornit: fiecare vizitator trece printr-o verificare de câteva secunde"
			}
			return msg, s.Sites.SetCFAttack(ctx, zone, on)
		case "purge":
			return "Cache-ul Cloudflare a fost golit", s.Sites.PurgeCF(ctx, zone)
		}
		return "", errors.New("operație necunoscută")
	})
}
