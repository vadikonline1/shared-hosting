package cms

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSearch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/plugins/info/1.2/" && r.FormValue("request[search]") == "a & b" {
			w.Write([]byte(`{"plugins":[{"slug":"x","name":"X &amp; Y","version":"1.0","author":"<a href=\"http://e\">Eu</a>","short_description":"<b>Bun</b>","requires_php":false,"tested":"7.0","last_updated":"2026-12-27 1:00am GMT","active_installs":2000000,"rating":90}]}`))
			return
		}
		w.Write([]byte(`{"themes":[{"slug":"t","name":"T","version":"2","author":{"display_name":"Ana"},"description":"Temă","active_installs":1500}]}`))
	}))
	defer srv.Close()
	c := &WPCLI{Directory: srv.URL}
	p, err := c.Search(context.Background(), "plugin", "a & b")
	if err != nil || len(p) != 1 || p[0].Name != "X & Y" || p[0].Author != "Eu" || p[0].About != "Bun" || p[0].PHP != "" || p[0].Updated != "2026-12-27" || p[0].Used() != "peste 2 mil. de site-uri" {
		t.Errorf("%+v %v", p, err)
	}
	p, err = c.Search(context.Background(), "theme", "t")
	if err != nil || len(p) != 1 || p[0].Author != "Ana" || p[0].About != "Temă" || p[0].Used() != "peste 1.500 de site-uri" {
		t.Errorf("%+v %v", p, err)
	}
}
