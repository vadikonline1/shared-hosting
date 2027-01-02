package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var loginMarkRe = regexp.MustCompile(`<html [^>]*data-login="([0-9a-f]{16})"`)

// Warnings are closed until the next login: the mark the browser compares must
// stay the same during a login, change with the next, and not be the token.
func TestLoginMark(t *testing.T) {
	e := newEnv(t)
	mark := func(path string) string {
		t.Helper()
		_, b := e.get(path)
		m := loginMarkRe.FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("%s: no login mark", path)
		}
		if strings.Contains(e.csrf, m[1]) {
			t.Error("the mark gives away the token")
		}
		return m[1]
	}
	if _, b := e.get("/login"); strings.Contains(b, "data-login=") {
		t.Error("mark without a login")
	}
	e.login()
	first := mark("/")
	if mark("/sites") != first {
		t.Error("the mark changes during a login")
	}
	e.post("/logout", url.Values{})
	e.get("/login")
	e.login()
	if mark("/") == first {
		t.Error("the same mark after a new login")
	}
}
