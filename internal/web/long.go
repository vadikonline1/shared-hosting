package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"sync/atomic"
	"time"
)

// longWait is how long a page waits for an operation: the web server gives up
// after five minutes, Cloudflare after 100 seconds.
var longWait = 60 * time.Second

// longDone is the end of an operation: where to go and what to say.
type longDone struct {
	to, msg string
	err     error
}

// long runs an operation that can take minutes (backup, restore, an image to
// download). The page shows its result if it comes soon; otherwise the
// operation goes on and the result is sent as a notification. fn must not use
// the request: it may be over by then.
func (s *Server) long(w http.ResponseWriter, r *http.Request, to, title string, siteID int64, fn func(context.Context) longDone) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 6*time.Hour)
	path := r.URL.Path
	done := make(chan longDone, 1)
	var left atomic.Bool // set once: by the page that stops waiting or by the result it still shows
	go func() {
		defer cancel()
		d := longRun(ctx, to, fn)
		done <- d
		if left.CompareAndSwap(false, true) {
			return
		}
		subject, body := "✅ "+title+": gata", d.msg
		if d.err != nil {
			log.Printf("POST %s: %v", path, d.err)
			subject, body = "❌ "+title+": a eșuat", d.err.Error()
		}
		if s.Sites.Notify != nil {
			s.Sites.Notify(subject, body)
		}
		if siteID != 0 {
			s.Sites.TellOwners(siteID, subject, body, d.to)
		}
	}()
	select {
	case d := <-done:
		back(w, r, d.to, d.err, d.msg)
	case <-time.After(longWait):
		if !left.CompareAndSwap(false, true) { // it ended right now
			d := <-done
			back(w, r, d.to, d.err, d.msg)
			return
		}
		back(w, r, to, nil, title+": durează mai mult și continuă în fundal. Primești o notificare la sfârșit.")
	}
}

func longRun(ctx context.Context, to string, fn func(context.Context) longDone) (d longDone) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("panic: %v\n%s", p, debug.Stack())
			d = longDone{to: to, err: fmt.Errorf("eroare internă")}
		}
	}()
	return fn(ctx)
}
