package docker

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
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
