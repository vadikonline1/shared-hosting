package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/setup"
)

const setupCookie = "hpanel_setup"

// SetupPage is the page the installer shows once, before anything else runs
// (hpanel setup): panel address, e-mail and the admin's password. It has no
// database and no session: the code printed in the terminal is the only key.
type SetupPage struct {
	Code string // printed by the installer, part of the link
	// Host and Email prefill the form.
	Host, Email string
	// Save stores the answers. Done is closed after the first success.
	Save func(setup.Answers) error
	Done chan struct{}
	// WrongDelay slows down guessing (one attempt at a time).
	WrongDelay time.Duration

	guess sync.Mutex
	mu    sync.Mutex
	saved bool
	tpl   *template.Template
}

type setupData struct {
	Step        string // "code", "form" or "done"
	Host, Email string
	IP          string
}

func (p *SetupPage) Handler() (http.Handler, error) {
	t, err := template.New("layout.html").Funcs(funcs).ParseFS(tplFS, "templates/layout.html", "templates/setup.html")
	if err != nil {
		return nil, err
	}
	p.tpl = t
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", p.show)
	mux.HandleFunc("POST /cod", p.enterCode)
	mux.HandleFunc("POST /{$}", p.submit)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", http.StatusSeeOther) })
	h := securityHeaders(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		h.ServeHTTP(w, r)
	}), nil
}

func (p *SetupPage) render(w http.ResponseWriter, status int, d setupData, errMsg string) {
	h := w.Header()
	// The certificate is self-signed and the address temporary.
	h.Del("Strict-Transport-Security")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := p.tpl.Execute(w, page{Title: "Configurare", Error: errMsg, Data: d}); err != nil {
		log.Printf("render setup: %v", err)
	}
}

func (p *SetupPage) codeOK(got string) bool {
	a, b := sha256.Sum256([]byte(setup.NormalizeCode(got))), sha256.Sum256([]byte(setup.NormalizeCode(p.Code)))
	return p.Code != "" && subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func (p *SetupPage) allowed(r *http.Request) bool {
	c, err := r.Cookie(setupCookie)
	return err == nil && p.codeOK(c.Value)
}

func (p *SetupPage) isSaved() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.saved
}

// try checks a code; wrong ones wait in line, whatever address they come from.
func (p *SetupPage) try(w http.ResponseWriter, r *http.Request, code string) {
	if !p.codeOK(code) {
		p.guess.Lock()
		time.Sleep(p.WrongDelay)
		p.guess.Unlock()
		p.render(w, http.StatusForbidden, setupData{Step: "code"}, "Cod greșit. Copiază-l din terminalul în care rulează instalarea.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: setupCookie, Value: setup.NormalizeCode(code), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusSeeOther) // the code leaves the address bar
}

func (p *SetupPage) show(w http.ResponseWriter, r *http.Request) {
	switch code := r.URL.Query().Get("cod"); {
	case p.isSaved():
		p.render(w, http.StatusGone, setupData{Step: "closed"}, "")
	case code != "":
		p.try(w, r, code)
	case p.allowed(r):
		p.render(w, http.StatusOK, setupData{Step: "form", Host: p.Host, Email: p.Email}, "")
	default:
		p.render(w, http.StatusOK, setupData{Step: "code"}, "")
	}
}

func (p *SetupPage) enterCode(w http.ResponseWriter, r *http.Request) {
	if p.isSaved() {
		p.render(w, http.StatusGone, setupData{Step: "closed"}, "")
		return
	}
	p.try(w, r, r.PostFormValue("cod"))
}

func (p *SetupPage) submit(w http.ResponseWriter, r *http.Request) {
	if !p.allowed(r) {
		p.render(w, http.StatusForbidden, setupData{Step: "code"}, "Introdu întâi codul din terminal.")
		return
	}
	d := setupData{Step: "form", Host: r.PostFormValue("hostname"), Email: r.PostFormValue("email")}
	a, err := setup.New(d.Host, d.Email, r.PostFormValue("password"), r.PostFormValue("password2"))
	if err != nil {
		p.render(w, http.StatusUnprocessableEntity, d, err.Error())
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.saved {
		p.render(w, http.StatusGone, setupData{Step: "closed"}, "")
		return
	}
	if err := p.Save(a); err != nil {
		log.Printf("setup: %v", err)
		p.render(w, http.StatusInternalServerError, d, "Datele nu au putut fi salvate; vezi terminalul.")
		return
	}
	p.saved = true
	p.render(w, http.StatusOK, setupData{Step: "done", Host: a.Hostname, Email: a.Email, IP: setup.HostOnly(r.Host)}, "")
	close(p.Done)
}
