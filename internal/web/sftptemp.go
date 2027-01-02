package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/firewall"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// sftpTemp creates a temporary SFTP account for the site and, when an IP
// is given, opens the SFTP port for that IP for the same time.
func (s *Server) sftpTemp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	to := fmt.Sprintf("/sites/%d#sftp", site.ID)
	ip := strings.TrimSpace(r.FormValue("ip"))
	if r.FormValue("my_ip") == "1" {
		ip = clientIP(r)
	}
	var rule *firewall.Rule
	if ip != "" {
		if s.FirewallRules == "" {
			back(w, r, to, errors.New("firewall-ul nu e gestionat de panel: lasă IP-ul gol"), "")
			return
		}
		base, err := firewall.LoadBase(s.FirewallBase)
		if err != nil {
			back(w, r, to, err, "")
			return
		}
		rule = &firewall.Rule{Port: base.SFTPPort, Proto: "tcp", Source: ip}
		if err := rule.Validate(); err != nil {
			back(w, r, to, err, "")
			return
		}
		if rule.Source == "" || strings.HasSuffix(rule.Source, "/0") {
			back(w, r, to, errors.New("accesul temporar se deschide pentru un singur IP"), "")
			return
		}
		if own, ok := store.IPPrefix(clientIP(r)); (!ok || rule.Source != own.String()) && s.stepNeeded(r) {
			back(w, r, accessURL+"#pas", errStep, "")
			return
		}
	}
	t, err := s.Sites.AddTempSFTP(site.ID, r.FormValue("ttl"))
	if err != nil {
		back(w, r, to, err, "")
		return
	}
	msg := fmt.Sprintf("Cont SFTP temporar creat până la %s. Utilizator: %s · Parolă: %s (afișată o singură dată)",
		t.Expires.Format("2006-01-02 15:04"), t.Username, t.Password)
	if rule != nil {
		err := s.Store.AddFirewallRule(store.FirewallRule{Port: rule.Port, Proto: rule.Proto, Source: rule.Source,
			Note: "SFTP temporar " + site.Domain + " (" + t.Username + ")", Expires: t.Expires})
		switch {
		case errors.Is(err, store.ErrRuleExists):
			msg += ". Portul SFTP era deja deschis pentru " + rule.Source
		case err != nil:
			msg += ". Portul nu a putut fi deschis: " + err.Error()
		default:
			if err := s.syncFirewall(); err != nil {
				msg += ". Portul nu a putut fi deschis: " + err.Error()
			} else {
				msg += fmt.Sprintf(". Portul SFTP %d e deschis pentru %s până atunci", rule.Port, rule.Source)
			}
		}
	}
	back(w, r, to, nil, msg)
}

// ExpireLoop removes temporary SFTP accounts and firewall rules when their
// time is up, and applies the firewall again.
func (s *Server) ExpireLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.expireTemporary(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) expireTemporary(now time.Time) {
	s.parts.expire(now)
	if n, err := s.Store.DeleteExpiredSFTPUsers(now); err != nil {
		log.Printf("conturi SFTP expirate: %v", err)
	} else if n > 0 {
		log.Printf("%d conturi SFTP temporare au expirat", n)
	}
	n, err := s.Store.DeleteExpiredFirewallRules(now)
	if err != nil {
		log.Printf("reguli firewall expirate: %v", err)
		return
	}
	if n > 0 && s.FirewallRules != "" {
		if err := s.syncFirewall(); err != nil {
			log.Printf("firewall: %v", err)
		}
	}
}
