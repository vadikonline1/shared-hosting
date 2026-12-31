package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunOnce(t *testing.T) {
	var calls []string
	var made map[string]any
	typed := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path[strings.Index(r.URL.Path, "/containers"):]
		calls = append(calls, r.Method+" "+p)
		switch {
		case p == "/containers/create":
			json.NewDecoder(r.Body).Decode(&made)
			w.WriteHeader(201)
			io.WriteString(w, `{"Id":"x"}`)
		case strings.HasSuffix(p, "/attach"):
			c, rw, _ := w.(http.Hijacker).Hijack()
			io.WriteString(c, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			go func() {
				defer c.Close()
				io.WriteString(c, "Parola: ")
				l, _ := bufio.NewReader(rw).ReadString('\n')
				typed <- l
			}()
		case strings.HasSuffix(p, "/wait"):
			if l := <-typed; l != "secret\n" {
				t.Errorf("typed %q", l)
			}
			io.WriteString(w, `{"StatusCode":0}`)
		case r.Method == "DELETE", strings.HasSuffix(p, "/start"):
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	c := &Client{hc: srv.Client(), base: srv.URL}
	if _, err := c.RunOnce(context.Background(), Spec{Name: "op", Image: "i"}, Answer{"Parola:", "secret"}); err != nil {
		t.Fatal(err)
	}
	if last := calls[len(calls)-1]; last != "DELETE /containers/op" || made["Tty"] != true {
		t.Fatalf("%v %v", calls, made)
	}
	if b, _ := json.Marshal(made); strings.Contains(string(b), "secret") {
		t.Fatal("the answer is in the container's configuration")
	}
}
