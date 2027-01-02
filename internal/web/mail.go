package web

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/mail"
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
	data["MailHost"] = s.Sites.MailHost // the server's own name, for PTR
	data["MailClient"] = s.Sites.MailClient(site)
	data["MailSend"] = s.Mailer != nil && s.Mailer.Addr != ""
	boxes, _ := s.Store.Mailboxes(site.ID)
	var views []mailboxView
	for _, b := range boxes {
		views = append(views, mailboxView{Mailbox: b, Usage: s.Sites.MailboxUsage(site, b.Local)})
	}
	data["Mailboxes"] = views
	data["NewMailbox"] = mailboxView{Mailbox: store.Mailbox{KeepCopy: true}}
	aliases, _ := s.Store.MailAliases(site.ID)
	data["Aliases"] = aliases
	recs, err := s.Sites.MailRecords(site)
	data["MailRecords"], data["MailRecordsErr"] = recs, err
	spfData(site, data)
}

// genPassword makes a password that is easy to read out and type: no
// characters that look alike, in groups (93 bits).
func genPassword() string {
	const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var out strings.Builder
	for i := range 16 {
		if i > 0 && i%4 == 0 {
			out.WriteByte('-')
		}
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars)))) // never fails
		out.WriteByte(chars[n.Int64()])
	}
	return out.String()
}

func mailboxOpts(r *http.Request) sites.MailboxOpts {
	q, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("quota_mb")))
	return sites.MailboxOpts{QuotaMB: q, SendOnly: r.FormValue("kind") == "sendonly", Forward: r.FormValue("forward"),
		KeepCopy: r.FormValue("drop") != "1", Cc: r.FormValue("cc"), Bcc: r.FormValue("bcc")}
}

// mailInfoTo is where the form wants the login data sent ("" = nowhere).
func mailInfoTo(r *http.Request) (string, error) {
	to := strings.ToLower(strings.TrimSpace(r.FormValue("send_to")))
	if to == "" {
		return "", nil
	}
	return to, mail.ValidAddress(to)
}

var errOwnAddress = errors.New("trimite parola la altă adresă: pe aceasta nu o poți citi fără ea")

// mailboxPassword sets a new password and mails it, or only mails how to
// connect (kind=info).
func (s *Server) mailboxPassword(r *http.Request, site *store.Site, id int64) (string, error) {
	to, err := mailInfoTo(r)
	if err != nil {
		return "", err
	}
	b, err := s.Store.Mailbox(site.ID, id)
	if err != nil {
		return "", err
	}
	addr := b.Local + "@" + site.Domain
	if r.FormValue("kind") == "info" {
		if to == "" {
			return "", errors.New("scrie adresa la care se trimit instrucțiunile")
		}
		return s.sendMailInfo(addr, site, addr, to, "", b.SendOnly)
	}
	pw := r.FormValue("password")
	if to == addr {
		return "", errOwnAddress
	}
	if err := s.Sites.SetMailboxPassword(site.ID, id, pw); err != nil {
		return "", err
	}
	return s.sendMailInfo("Parolă schimbată pentru "+addr, site, addr, to, pw, b.SendOnly)
}

// sendMailInfo mails how to connect to a mailbox and says how it went, after
// done. The password is only in that mail: it is not kept, logged or shown
// again.
func (s *Server) sendMailInfo(done string, site *store.Site, addr, to, password string, sendOnly bool) (string, error) {
	if to == "" {
		return done, nil
	}
	fail := func(why string) (string, error) {
		log.Printf("date de conectare pentru %s spre %s: %s", addr, to, why)
		return "", errors.New(done + ", dar datele de conectare NU au fost trimise la " + to + ": " + why)
	}
	if s.Mailer == nil || s.Mailer.Addr == "" {
		return fail("trimiterea de e-mail nu e configurată pe server")
	}
	if !s.Auth.AllowMailInfo(site.ID) {
		return fail("prea multe trimiteri, încearcă peste o oră")
	}
	c := s.Sites.MailClient(site)
	if err := s.Mailer.SendTo(to, "Date de conectare pentru "+addr, mailInfo(addr, password, sendOnly, c)); err != nil {
		return fail(err.Error())
	}
	return done + ". Datele de conectare au fost trimise la " + to, nil
}

func mailInfo(addr, password string, sendOnly bool, c sites.MailClient) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Bună,\n\nAcestea sunt datele de conectare pentru căsuța de e-mail %s.\n\n", addr)
	fmt.Fprintf(&b, "Utilizator: %s (adresa completă)\n", addr)
	if password != "" {
		fmt.Fprintf(&b, "Parolă: %s\n", password)
	} else {
		b.WriteString("Parolă: cea pe care o ai deja\n")
	}
	if c.Webmail != "" {
		fmt.Fprintf(&b, "\nDin browser (webmail): %s\n", c.Webmail)
	}
	b.WriteString("\nÎn programul de e-mail (Outlook, Thunderbird, Apple Mail, telefon):\n\n")
	if !sendOnly {
		fmt.Fprintf(&b, "Primire, IMAP (recomandat)\n  Server: %s\n  Port: 993\n  Securitate: SSL/TLS\n\n", c.Host)
		fmt.Fprintf(&b, "Primire, POP3 (în loc de IMAP)\n  Server: %s\n  Port: 995\n  Securitate: SSL/TLS\n\n", c.Host)
	}
	fmt.Fprintf(&b, "Trimitere, SMTP\n  Server: %s\n  Port: 465 cu SSL/TLS sau 587 cu STARTTLS\n  Autentificare: da, cu același utilizator și aceeași parolă\n", c.Host)
	if sendOnly {
		b.WriteString("\nAceastă căsuță doar trimite: mesajele trimise către ea sunt refuzate.\n")
	}
	if password != "" {
		b.WriteString("\nPăstrează parola într-un loc sigur și șterge apoi acest mesaj.\n")
	}
	return b.String()
}

func (s *Server) mailOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	to := fmt.Sprintf("/sites/%d#mail", site.ID)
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
		// The address for the login data is checked first: a typing error
		// must not leave a mailbox whose password nobody got.
		var sendTo, addr string
		if sendTo, err = mailInfoTo(r); err != nil {
			break
		}
		if sendTo == strings.ToLower(strings.TrimSpace(r.FormValue("local")))+"@"+site.Domain {
			err = errOwnAddress
			break
		}
		o := mailboxOpts(r)
		o.Password = r.FormValue("password")
		if addr, err = s.Sites.AddMailbox(site.ID, r.FormValue("local"), o); err != nil {
			break
		}
		msg, err = s.sendMailInfo("Căsuță creată: "+addr, site, addr, sendTo, o.Password, o.SendOnly)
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
		case "mailbox/open":
			if err = s.openMailbox(w, site, id); err == nil {
				return
			}
		case "mailbox/update":
			err, msg = s.Sites.UpdateMailbox(site.ID, id, mailboxOpts(r)), "Căsuță actualizată"
		case "mailbox/password":
			msg, err = s.mailboxPassword(r, site, id)
		case "mailbox/delete":
			err, msg = s.Sites.DeleteMailbox(site.ID, id), "Căsuță ștearsă împreună cu mesajele ei"
		case "alias/update":
			err, msg = s.Sites.UpdateMailAlias(site.ID, id, r.FormValue("dest")), "Alias actualizat"
		case "alias/delete":
			err, msg = s.Sites.DeleteMailAlias(site.ID, id), "Alias șters"
		default:
			http.NotFound(w, r)
			return
		}
	}
	back(w, r, fmt.Sprintf("/sites/%d#mail", site.ID), err, msg)
}
