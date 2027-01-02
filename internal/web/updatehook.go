package web

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
)

const (
	settingUpdateHook   = "update_hook_secret"
	settingUpdateHookAt = "update_hook_at" // last accepted call, RFC 3339
)

// askUpdate touches the file hpanel-update.path watches.
func (s *Server) askUpdate() error {
	if s.UpdateTrigger == "" {
		return errors.New("actualizarea automată nu e configurată")
	}
	return os.WriteFile(s.UpdateTrigger, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o640)
}

// updateHookData is the address of the panel's own webhook, made at the first
// visit, and the time of its last call ("" = never).
func (s *Server) updateHookData(r *http.Request) (addr, last string) {
	if s.UpdateTrigger == "" {
		return "", ""
	}
	secret := s.Store.Setting(settingUpdateHook)
	if secret == "" {
		secret = auth.RandomToken(24)
		if err := s.Store.SetSetting(settingUpdateHook, secret); err != nil {
			log.Printf("webhook actualizare: %v", err)
			return "", ""
		}
	}
	if t, err := time.Parse(time.RFC3339, s.Store.Setting(settingUpdateHookAt)); err == nil {
		last = t.Local().Format("02.01.2006 15:04:05")
	}
	return fmt.Sprintf("https://%s/hooks/update/%s", s.linkHost(r), secret), last
}

// updateHook is the public webhook of the panel's repository:
// POST /hooks/update/{secret}. It only asks for the same check as the
// "Verifică acum" button: what is installed always comes from main, never
// from the request. The body is read only to skip pushes to other branches.
func (s *Server) updateHook(w http.ResponseWriter, r *http.Request) {
	secret := s.Store.Setting(settingUpdateHook)
	if s.UpdateTrigger == "" || secret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(r.PathValue("secret"))) != 1 {
		http.NotFound(w, r)
		return
	}
	if err := s.Store.SetSetting(settingUpdateHookAt, time.Now().UTC().Format(time.RFC3339)); err != nil {
		log.Printf("webhook actualizare: %v", err)
	}
	if ref := pushedRef(r); ref != "" && ref != "refs/heads/main" {
		fmt.Fprintln(w, "ignorat: panelul se actualizează doar din main")
		return
	}
	if err := s.askUpdate(); err != nil {
		log.Printf("webhook actualizare: %v", err)
		http.Error(w, "verificarea nu a pornit", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprintln(w, "verificare pornită")
}

// pushedRef is the ref in a push event, sent as JSON or as a form with the
// JSON in "payload" (GitHub's default). "" when there is none: a ping, another
// event, or a body too large to read.
func pushedRef(r *http.Request) string {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return ""
	}
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t == "application/x-www-form-urlencoded" {
		v, err := url.ParseQuery(string(body))
		if err != nil {
			return ""
		}
		body = []byte(v.Get("payload"))
	}
	var p struct {
		Ref string `json:"ref"`
	}
	if json.Unmarshal(body, &p) != nil {
		return ""
	}
	return p.Ref
}
