package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/opencloud"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// cloudSite is siteFromPath for the pages of an OpenCloud.
func (s *Server) cloudSite(w http.ResponseWriter, r *http.Request) (*store.Site, bool) {
	site, ok := s.siteFromPath(w, r)
	if ok && !sites.IsCloud(site) {
		http.NotFound(w, r)
		return nil, false
	}
	return site, ok
}

func (s *Server) cloudPage(w http.ResponseWriter, r *http.Request) {
	if site, ok := s.cloudSite(w, r); ok {
		s.renderCloud(w, r, site, nil, nil, "", "")
	}
}

// renderCloud shows the page. form, when set, is what somebody typed and could
// not be used yet, with notes about it.
func (s *Server) renderCloud(w http.ResponseWriter, r *http.Request, site *store.Site, form *opencloud.Config, notes []string, ok, bad string) {
	st := s.Sites.Cloud(site)
	c := st.Config
	// Secrets never go back to the page; an empty field keeps them.
	has := map[string]bool{"admin": c.AdminPassword != "", "s3": c.S3.SecretKey != "", "smtp": c.SMTP.Password != ""}
	if form != nil {
		c = *form
	}
	c.AdminPassword, c.S3.SecretKey, c.SMTP.Password = "", "", ""
	data := map[string]any{"Site": site, "C": c, "Has": has, "Cloud": st, "Run": st.Run, "Installed": sites.CloudInstalled(site), "Notes": notes,
		"Off": s.Sites.Apps == nil, "Languages": opencloud.Languages}
	if data["Installed"] == true {
		data["State"], data["StateErr"] = s.Sites.AppState(r.Context(), site)
		data["Backups"] = s.Sites.CloudBackups(site)
	}
	data["HTTPS"] = s.Sites.SiteHTTPS(site)
	s.render(w, r, "opencloud", site.Domain+" · OpenCloud", data, ok, bad)
}

func (s *Server) cloudState(w http.ResponseWriter, r *http.Request) {
	site, ok := s.cloudSite(w, r)
	if !ok {
		return
	}
	var out struct {
		Running bool   `json:"running"`
		Step    string `json:"step"`
	}
	if run := s.Sites.Cloud(site).Run; run != nil {
		out.Running, out.Step = run.Running, run.Step
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// cloudForm reads the settings form over the saved settings.
func cloudForm(r *http.Request, c opencloud.Config) (opencloud.Config, error) {
	var bad string
	num := func(p *int, name, label string) {
		v := strings.TrimSpace(r.FormValue(name))
		n, err := strconv.Atoi(v)
		if err != nil && bad == "" {
			bad = label + ": scrie un număr"
		}
		*p = n
	}
	secret := func(p *string, name string) {
		if v := r.FormValue(name); v != "" {
			*p = v
		}
	}
	on := func(name string) bool { return r.FormValue(name) == "1" }
	if v := r.FormValue("channel"); v != "" {
		c.Channel, c.Version = v, r.FormValue("version")
	}
	if v := r.FormValue("kind"); v != "" {
		c.Storage = v
	}
	c.S3.Endpoint, c.S3.Region, c.S3.Bucket, c.S3.AccessKey = r.FormValue("s3_endpoint"), r.FormValue("s3_region"), r.FormValue("s3_bucket"), r.FormValue("s3_key")
	secret(&c.S3.SecretKey, "s3_secret")
	secret(&c.AdminPassword, "admin_password")
	c.SMTP.On, c.SMTP.Host, c.SMTP.Sender = on("smtp"), r.FormValue("smtp_host"), r.FormValue("smtp_sender")
	c.SMTP.Encryption, c.SMTP.Insecure = r.FormValue("smtp_enc"), on("smtp_insecure")
	if c.SMTP.User = strings.TrimSpace(r.FormValue("smtp_user")); c.SMTP.User == "" {
		c.SMTP.Password = ""
	} else {
		secret(&c.SMTP.Password, "smtp_password")
	}
	num(&c.SMTP.Port, "smtp_port", "Portul SMTP")
	num(&c.ArchiveGB, "archive_gb", "Arhiva la descărcare")
	num(&c.TrashPersonal, "trash_personal", "Coșul personal")
	num(&c.TrashProject, "trash_project", "Coșul spațiilor")
	num(&c.MemoryGB, "memory_gb", "Memoria")
	c.Language, c.Extra = r.FormValue("language"), strings.TrimSpace(r.FormValue("extra"))
	c.BasicAuth, c.Insecure, c.BackupLive = on("basic_auth"), on("insecure"), !on("backup_stop")
	c.ManualUpdate = !on("auto_update")
	if bad != "" {
		return c, fmt.Errorf("%s", bad)
	}
	return c, nil
}

func (s *Server) cloudOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.cloudSite(w, r)
	if !ok {
		return
	}
	to, op := fmt.Sprintf("/sites/%d/opencloud", site.ID), r.PathValue("op")
	saved := s.Sites.Cloud(site).Config
	switch op {
	case "import": // only before the installation: fills in the form
		if sites.CloudInstalled(site) {
			back(w, r, to, fmt.Errorf("OpenCloud e deja instalat"), "")
			return
		}
		c, notes, err := opencloud.FromEnv(r.FormValue("env"), saved)
		if err == nil {
			err = s.Sites.DraftCloud(site, c)
		}
		if err != nil {
			s.renderCloud(w, r, site, nil, nil, "", "opencloud.env: "+err.Error())
			return
		}
		s.renderCloud(w, r, site, nil, notes, "Am citit fișierul. Verifică câmpurile de mai jos, apoi apasă Instalează.", "")
	case "install", "save":
		c, err := cloudForm(r, saved)
		if err == nil {
			err = s.Sites.StartCloud(r.Context(), site.ID, op, sites.CloudOpts{Config: c})
		}
		if err != nil { // with what was typed; the page does not show the secrets
			if op == "install" {
				_ = s.Sites.DraftCloud(site, c)
			}
			s.renderCloud(w, r, site, &c, nil, "", err.Error())
			return
		}
		back(w, r, to, nil, "Operația a pornit.")
	case "update":
		c := saved
		c.Channel, c.Version = r.FormValue("channel"), strings.TrimSpace(r.FormValue("version"))
		back(w, r, to, s.Sites.StartCloud(r.Context(), site.ID, op, sites.CloudOpts{Config: c}), "Actualizarea a pornit.")
	case "password":
		back(w, r, to, s.Sites.StartCloud(r.Context(), site.ID, op, sites.CloudOpts{Password: r.FormValue("password")}), "Parola se schimbă.")
	case "restore":
		back(w, r, to, s.Sites.StartCloud(r.Context(), site.ID, op, sites.CloudOpts{Backup: r.FormValue("backup")}), "Restaurarea a pornit.")
	default:
		http.NotFound(w, r)
	}
}
