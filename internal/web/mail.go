package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/ols"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type spfChoice struct {
	sites.SPFProvider
	On bool
}

// spfData is the "external senders" part of the SPF form.
func spfData(site *store.Site, data map[string]any) {
	incs, _ := sites.ParseSPFIncludes(site.SPFInclude)
	on := map[string]bool{}
	for _, i := range incs {
		on[i] = true
	}
	var choices []spfChoice
	known := map[string]bool{}
	for _, p := range sites.SPFProviders {
		choices = append(choices, spfChoice{p, on[p.Include]})
		known[p.Include] = true
	}
	var custom []string
	for _, i := range incs {
		if !known[i] {
			custom = append(custom, i)
		}
	}
	data["SPFChoices"] = choices
	data["SPFCustom"] = strings.Join(custom, " ")
	data["SPFLookups"] = sites.SPFLookups(incs)
	data["SPFMax"] = sites.SPFMaxLookups
}

type mailboxView struct {
	store.Mailbox
	Usage int64
}

// mailData is the e-mail part of the site page.
func (s *Server) mailData(site *store.Site, data map[string]any) {
	data["MailOn"] = s.Sites.MailOn()
	if !s.Sites.MailOn() || !s.Store.MailEnabled(site.ID) {
		return
	}
	data["MailEnabled"] = true
	data["MailHost"] = s.Sites.MailHost
	if s.Sites.OLS != nil && s.Sites.OLS.WebmailOn() {
		// webmail.<domain> only exists with the panel aliases on.
		h := ols.WebmailHost(s.Sites.OLS.PanelHost)
		if site.PanelAlias {
			h = ols.WebmailHost(site.Domain)
		}
		data["WebmailURL"] = "https://" + h + "/"
	}
	boxes, _ := s.Store.Mailboxes(site.ID)
	var views []mailboxView
	for _, b := range boxes {
		views = append(views, mailboxView{Mailbox: b, Usage: s.Sites.MailboxUsage(site, b.Local)})
	}
	data["Mailboxes"] = views
	aliases, _ := s.Store.MailAliases(site.ID)
	data["Aliases"] = aliases
	recs, err := s.Sites.MailRecords(site)
	data["MailRecords"], data["MailRecordsErr"] = recs, err
	spfData(site, data)
}

func (s *Server) mailOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	to := fmt.Sprintf("/sites/%d#mail", site.ID)
	quota := func() int { q, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("quota_mb"))); return q }
	var err error
	msg := "Salvat"
	op := r.PathValue("op")
	if (op == "enable" || op == "disable" || op == "dns") && !user(r).IsAdmin() {
		http.Error(w, "acces permis doar administratorilor", http.StatusForbidden)
		return
	}
	switch op {
	case "enable":
		err, msg = s.Sites.EnableMail(r.Context(), site.ID), "E-mail activat pentru "+site.Domain
	case "disable":
		err, msg = s.Sites.DisableMail(r.Context(), site.ID), "E-mail dezactivat"
	case "mailbox":
		err, msg = s.Sites.AddMailbox(site.ID, r.FormValue("local"), r.FormValue("password"), quota()), "Căsuță creată"
	case "alias":
		err, msg = s.Sites.AddMailAlias(site.ID, r.FormValue("local"), r.FormValue("dest")), "Alias creat"
	case "spf":
		_ = r.ParseForm()
		raw := strings.Join(append(r.Form["prov"], r.FormValue("custom")), " ")
		err, msg = s.Sites.SetSPFIncludes(site.ID, raw), "SPF actualizat"
		if err == nil && site.CFZone != "" {
			if _, e := s.Sites.SyncMailDNS(r.Context(), site.ID); e != nil {
				msg += ", dar publicarea în Cloudflare a eșuat: " + e.Error()
			} else {
				msg += " și publicat în Cloudflare"
			}
		}
	case "dns":
		recs, e := s.Sites.SyncMailDNS(r.Context(), site.ID)
		err, msg = e, "Înregistrările de e-mail au fost publicate în Cloudflare"
		var skipped []string
		for _, rec := range recs {
			if rec.Status != "" && rec.Status != "ok" {
				skipped = append(skipped, rec.Type+" "+rec.Name)
			}
		}
		if len(skipped) > 0 {
			msg += ". Lăsate neschimbate (există deja, nu sunt create de panel): " + strings.Join(skipped, ", ")
		}
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, to, err, msg)
}

func (s *Server) mailItemOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "item")
	msg := "Salvat"
	if err == nil {
		switch r.PathValue("kind") + "/" + r.PathValue("op") {
		case "mailbox/update":
			q, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("quota_mb")))
			err, msg = s.Sites.UpdateMailbox(site.ID, id, r.FormValue("password"), q), "Căsuță actualizată"
		case "mailbox/delete":
			err, msg = s.Sites.DeleteMailbox(site.ID, id), "Căsuță ștearsă împreună cu mesajele ei"
		case "alias/delete":
			err, msg = s.Sites.DeleteMailAlias(site.ID, id), "Alias șters"
		default:
			http.NotFound(w, r)
			return
		}
	}
	back(w, r, fmt.Sprintf("/sites/%d#mail", site.ID), err, msg)
}
