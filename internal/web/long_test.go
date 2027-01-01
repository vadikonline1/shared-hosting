package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An operation longer than the page's patience goes on, also when the browser
// has left, and its end is told by a notification.
func TestLongOperation(t *testing.T) {
	e := newEnv(t)
	old := longWait
	longWait = 100 * time.Millisecond
	defer func() { longWait = old }()
	told := make(chan string, 4)
	e.srv.Sites.Notify = func(subject, body string) { told <- subject + "|" + body }

	run := func(fn func(context.Context) longDone) string {
		ctx, cancel := context.WithCancel(context.Background())
		w := httptest.NewRecorder()
		e.srv.long(w, httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(ctx), "/away", "Backup a.ro", 0, fn)
		cancel() // the page is gone
		return w.Header().Get("Location") + " " + w.Header().Get("Set-Cookie")
	}
	if got := run(func(context.Context) longDone { return longDone{"/done", "gata", nil} }); !strings.HasPrefix(got, "/done ") {
		t.Fatal(got)
	}
	for _, want := range []error{nil, errors.New("disc plin")} {
		goOn := make(chan bool)
		if got := run(func(ctx context.Context) longDone {
			<-goOn
			return longDone{"/done", "gata", errors.Join(ctx.Err(), want)}
		}); !strings.HasPrefix(got, "/away ") || !strings.Contains(got, "fundal") {
			t.Fatal(got)
		}
		close(goOn)
		got := <-told
		if want == nil && got != "✅ Backup a.ro: gata|gata" || want != nil && !strings.Contains(got, "a eșuat|disc plin") {
			t.Fatal(got)
		}
	}
	if got := run(func(context.Context) longDone { panic("x") }); !strings.Contains(got, "eroare") {
		t.Fatal(got)
	}
	select {
	case s := <-told:
		t.Fatalf("told twice: %s", s)
	case <-time.After(200 * time.Millisecond):
	}
}
