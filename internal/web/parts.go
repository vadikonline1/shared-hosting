package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/sysinfo"
)

// Cloudflare refuses a request over 100 MB (200 MB on Business) with "413
// Payload Too Large" before it reaches this server. So static/upload.js sends
// the body of a large form in parts, to partsURL or to the same name under a
// database tool, and then posts the form's address with ?hp_body=<id>: here
// the parts take the place of the empty body, and the page that handles the
// form doesn't know the difference.
const (
	partsURL      = "/upload-parts"
	toolPartsPath = "/hpanel-upload-parts"
	toolPartsJS   = "/hpanel-upload.js"
	bodyParam     = "hp_body"

	maxPart     = 16 << 20
	maxBody     = 2 << 30   // a form of the panel sent in parts
	maxToolBody = 520 << 20 // phpMyAdmin's post_max_size (ols.go)
	maxDirect   = 512 << 20 // a form sent in one request
	partsIdle   = time.Hour
	partsPer    = 3 // unfinished bodies of one session
)

var errBodyGone = errors.New("fișierul trimis nu mai e pe server (încărcarea a expirat sau a fost întreruptă), încearcă din nou")

// partBody is a request body that arrives in parts.
type partBody struct {
	mu         sync.Mutex
	owner, typ string
	file       string
	size, have int64
	gone       bool
	used       time.Time // guarded by bodyParts.mu
}

// bodyParts keeps the unfinished bodies. Each belongs to one session, and to
// the panel or to one database's tool.
type bodyParts struct {
	dir string
	mu  sync.Mutex
	m   map[string]*partBody
}

func (b *bodyParts) drop(id string) {
	p := b.m[id]
	delete(b.m, id)
	if p != nil {
		p.mu.Lock()
		p.gone = true
		os.Remove(p.file)
		p.mu.Unlock()
	}
}

// expire removes the bodies nobody finished.
func (b *bodyParts) expire(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, p := range b.m {
		if now.Sub(p.used) > partsIdle {
			b.drop(id)
		}
	}
}

func (b *bodyParts) start(owner, typ string, size int64) (string, error) {
	if t, v, err := mime.ParseMediaType(typ); err != nil || t != "multipart/form-data" || v["boundary"] == "" {
		return "", errors.New("formular invalid")
	}
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return "", err
	}
	// The form is copied again when it is read and when a file is put in place.
	if free, ok := sysinfo.DiskFree(b.dir); ok && free < uint64(size)*3 {
		return "", errors.New("nu e loc pe discul serverului pentru fișier")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for {
		n, oldest := 0, ""
		for id, p := range b.m {
			if p.owner != owner {
				continue
			}
			if n++; oldest == "" || p.used.Before(b.m[oldest].used) {
				oldest = id
			}
		}
		if n < partsPer {
			break
		}
		b.drop(oldest)
	}
	id := auth.RandomToken(24)
	f, err := os.CreateTemp(b.dir, "body-")
	if err != nil {
		return "", err
	}
	f.Close()
	if b.m == nil {
		b.m = map[string]*partBody{}
	}
	b.m[id] = &partBody{owner: owner, typ: typ, size: size, file: f.Name(), used: timeNow()}
	return id, nil
}

func (b *bodyParts) find(id, owner string) *partBody {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.m[id]
	if p == nil || p.owner != owner {
		return nil
	}
	p.used = timeNow()
	return p
}

// write puts a part at off. A part sent again, because its answer was lost,
// writes the same bytes in the same place.
func (b *bodyParts) write(id, owner string, off int64, data []byte) error {
	p := b.find(id, owner)
	if p == nil {
		return errBodyGone
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	end := off + int64(len(data))
	switch {
	case p.gone:
		return errBodyGone
	case off < 0 || off > p.have || end > p.size:
		return errors.New("bucată trimisă greșit, încearcă din nou")
	}
	f, err := os.OpenFile(p.file, os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(data, off)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && end > p.have {
		p.have = end
	}
	return err
}

// take opens a finished body and forgets it; the file has no name left, so it
// disappears when it is closed.
func (b *bodyParts) take(id, owner string) (*os.File, *partBody, error) {
	p := b.find(id, owner)
	if p == nil {
		return nil, nil, errBodyGone
	}
	p.mu.Lock()
	whole := p.have == p.size && !p.gone
	var f *os.File
	err := errBodyGone
	if whole {
		f, err = os.Open(p.file)
	}
	p.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m[id] != p { // taken by another request meanwhile
		f.Close()
		return nil, nil, errBodyGone
	}
	b.drop(id)
	return f, p, nil
}

// receive answers the requests of static/upload.js: ?size= starts a body and
// returns its id, ?id=&off= adds a part.
func (b *bodyParts) receive(w http.ResponseWriter, r *http.Request, owner string, limit int64) {
	q := r.URL.Query()
	if id := q.Get("id"); id != "" {
		off, err := strconv.ParseInt(q.Get("off"), 10, 64)
		if err != nil {
			http.Error(w, "cerere invalidă", http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPart))
		if err != nil {
			http.Error(w, "bucată incompletă sau prea mare", http.StatusBadRequest)
			return
		}
		if err := b.write(id, owner, off, data); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	size, err := strconv.ParseInt(q.Get("size"), 10, 64)
	if err != nil || size <= 0 {
		http.Error(w, "cerere invalidă", http.StatusBadRequest)
		return
	}
	if size > limit {
		// 422, not 413: that one is Cloudflare's.
		http.Error(w, fmt.Sprintf("fișierele sunt prea mari: cel mult %d MB odată. Pentru mai mult folosește SFTP.", limit>>20), http.StatusUnprocessableEntity)
		return
	}
	id, err := b.start(owner, q.Get("type"), size)
	if err != nil {
		log.Printf("încărcare pe bucăți: %v", err)
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, id)
}

// swap returns r with the body that came in parts. The caller closes it.
func (b *bodyParts) swap(r *http.Request, owner string) (*http.Request, io.Closer, error) {
	f, p, err := b.take(r.URL.Query().Get(bodyParam), owner)
	if err != nil {
		return nil, nil, err
	}
	r = r.Clone(r.Context())
	q := r.URL.Query()
	q.Del(bodyParam)
	r.URL.RawQuery = q.Encode()
	r.Body, r.ContentLength, r.TransferEncoding = f, p.size, nil
	r.Header.Set("Content-Type", p.typ)
	r.Header.Set("Content-Length", strconv.FormatInt(p.size, 10))
	return r, f, nil
}

func hasParts(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Query().Has(bodyParam)
}

// toolParts handles, for a database tool, the script that sends an import in
// parts and the parts themselves. It reports whether it answered.
func (s *Server) toolParts(w http.ResponseWriter, r *http.Request, path, owner string) bool {
	switch path {
	case toolPartsJS:
		b, err := staticFS.ReadFile("static/upload.js")
		if err != nil {
			http.NotFound(w, r)
			return true
		}
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(b)
		return true
	case toolPartsPath:
		// The header can't be sent from another site without its consent.
		if r.Method != http.MethodPost || r.Header.Get("X-HPanel-Parts") != "1" {
			http.Error(w, "cerere invalidă", http.StatusForbidden)
			return true
		}
		s.parts.receive(w, r, owner, maxToolBody)
		return true
	}
	return false
}

// initParts removes what was left by the previous run.
func (s *Server) initParts() {
	s.parts.dir = s.UploadDir
	if s.parts.dir == "" {
		s.parts.dir = filepath.Join(os.TempDir(), fmt.Sprintf("hpanel-uploads-%d", os.Getpid()))
	}
	old, _ := filepath.Glob(filepath.Join(s.parts.dir, "body-*"))
	for _, f := range old {
		os.Remove(f)
	}
}

// toolImportCtx lets an import go on when the page stops waiting: Cloudflare
// gives up after about two minutes.
func toolImportCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
}
