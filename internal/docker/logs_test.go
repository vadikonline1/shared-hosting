package docker

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCopyLogs(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 70_000)
	frame := func(kind byte, b []byte) []byte {
		n := len(b)
		return append([]byte{kind, 0, 0, 0, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, b...)
	}
	body := append(append(frame(1, []byte("out\n")), frame(2, big)...), frame(1, []byte("end\n"))...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("tail") != "all" {
			t.Error(r.URL)
		}
		w.Write(body)
	}))
	defer srv.Close()
	want := "out\n" + string(big) + "end\n"
	for i := 0; i < 2; i++ {
		var got bytes.Buffer
		if err := NewHTTP(srv.URL).CopyLogs(context.Background(), "c", &got); err != nil || got.String() != want {
			t.Fatalf("%d bytes, %v", got.Len(), err)
		}
		body, want = []byte("tty\n"), "tty\n"
	}
}

func TestProjectLogs(t *testing.T) {
	logs := map[string]string{
		"a": "2027-01-02T10:00:00.000000000Z one\n2027-01-02T10:00:03.000000000Z four\n",
		"b": "2027-01-02T10:00:01.000000000Z two\n2027-01-02T10:00:02.000000000Z\n2027-01-02T10:00:04.000000000Z five\n",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := strings.Split(r.URL.Path, "/"); {
		case p[len(p)-1] == "logs" && logs[p[len(p)-2]] != "":
			io.WriteString(w, logs[p[len(p)-2]])
		case p[len(p)-1] == "json":
			if r.URL.Query().Get("filters") != `{"label":["com.docker.compose.project=site-1"]}` {
				t.Error(r.URL)
			}
			io.WriteString(w, `[{"Id":"a","Labels":{"com.docker.compose.service":"web"}},{"Id":"b","Labels":{"com.docker.compose.service":"db"}},{"Id":"gone"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	got, err := NewHTTP(srv.URL).ProjectLogs(context.Background(), "site-1", 4)
	want := "2027-01-02T10:00:01.000000000Z db | two\n2027-01-02T10:00:02.000000000Z db | \n2027-01-02T10:00:03.000000000Z web | four\n2027-01-02T10:00:04.000000000Z db | five"
	if err != nil || got != want {
		t.Fatalf("%v\n%s", err, got)
	}
}
