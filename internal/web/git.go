package web

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/gitsync"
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
		data["GitTarget"] = g.Target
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
		URL: r.FormValue("url"), Mode: r.FormValue("mode"), Branch: r.FormValue("branch"), Variant: r.FormValue("variant"),
		Token: r.FormValue("token"), KeepToken: r.FormValue("clear_token") != "1",
		Target: r.FormValue("target"), Keep: r.FormValue("keep"), Interval: iv,
	})
	to := fmt.Sprintf("/sites/%d#git", site.ID)
	if err == nil {
		to = hostPage(site, s.Sites.GitHost(site, r.FormValue("target")), "git")
	}
	back(w, r, to, err, "Setările Git au fost salvate")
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
			if g.Mode == "release" {
				msg = "Deploy făcut: " + strings.TrimPrefix(g.LastRef, "refs/tags/") + ". Fișierele vechi sunt în backup/git/."
			}
			for _, v := range s.Sites.DockerFound(site) {
				if v.DocRoot == g.Target {
					msg += " Proiectul are " + v.File() + ": alege în secțiunea Docker dacă rulează în Docker, ca website sau amândouă."
				}
			}
		}
		return longDone{to, msg, err}
	})
}

// gitVariants answers with the archives and tag series of the newest release,
// for the address in the form (not saved yet).
func (s *Server) gitVariants(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	list, err := s.Sites.GitVariants(ctx, site.ID, r.FormValue("url"), r.FormValue("token"))
	out := struct {
		Variants []gitsync.Variant `json:"variants"`
		Error    string            `json:"error,omitempty"`
	}{Variants: list}
	if err != nil {
		out.Error = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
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
