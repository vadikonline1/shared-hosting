package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func (s *Server) gitData(r *http.Request, site *store.Site, data map[string]any) {
	data["GitOn"] = s.Sites.Git != nil
	data["GitKeep"] = ".env uploads"
	if site.IsPython() {
		data["GitKeep"] = sites.PythonGitKeep
	} else if site.IsRust() {
		data["GitKeep"] = sites.RustGitKeep
	}
	data["GitTargets"] = s.Sites.GitTargets(site)
	data["GitIntervals"] = sites.GitIntervals
	if g, err := s.Store.SiteGit(site.ID); err == nil {
		data["Git"] = g
	}
	if s.Sites.Git == nil {
		return
	}
	secret, err := s.Sites.GitHookSecret(site.ID)
	if err != nil {
		log.Printf("webhook git site %d: %v", site.ID, err)
		return
	}
	data["GitHookToken"] = secret
	data["GitHook"] = fmt.Sprintf("https://%s/hooks/git/%d/%s", s.linkHost(r), site.ID, secret)
}

func (s *Server) gitSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	iv, _ := strconv.Atoi(r.FormValue("interval"))
	err := s.Sites.SaveGit(site.ID, sites.GitOpts{
		URL: r.FormValue("url"), Mode: r.FormValue("mode"), Branch: r.FormValue("branch"),
		Token: r.FormValue("token"), KeepToken: r.FormValue("clear_token") != "1",
		Target: r.FormValue("target"), Keep: r.FormValue("keep"), Interval: iv,
	})
	back(w, r, fmt.Sprintf("/sites/%d#git", site.ID), err, "Setările Git au fost salvate")
}

func (s *Server) gitDeploy(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	to := fmt.Sprintf("/sites/%d#git", site.ID)
	s.long(w, r, to, "Deploy "+site.Domain, site.ID, func(ctx context.Context) longDone {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		sha, err := s.Sites.DeployGit(ctx, site.ID)
		if len(sha) > 12 {
			sha = sha[:12]
		}
		msg := "Deploy făcut: commit " + sha + ". Fișierele vechi sunt în backup/git/."
		if g, gerr := s.Store.SiteGit(site.ID); gerr == nil {
			for _, v := range s.Sites.DockerFound(site) {
				if v.DocRoot == g.Target {
					msg += " Proiectul are " + v.File() + ": alege în secțiunea Docker dacă rulează în Docker, ca website sau amândouă."
				}
			}
		}
		return longDone{to, msg, err}
	})
}

// gitHook is the public webhook: POST /hooks/git/{id}/{secret}. It only
// starts a deploy; nothing from the request body is used.
func (s *Server) gitHook(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !s.Sites.GitHookOK(id, r.PathValue("secret")) {
		http.NotFound(w, r)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		if _, err := s.Sites.DeployGit(ctx, id); err != nil && !strings.Contains(err.Error(), "rulează deja") {
			log.Printf("webhook git site %d: %v", id, err)
		}
	}()
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprintln(w, "deploy pornit")
}
