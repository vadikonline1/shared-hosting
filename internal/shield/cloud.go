package shield

import (
	"regexp"
	"slices"
	"time"
)

// A file sharing site (OpenCloud) looks like an attack to the other rules: a
// computer that synchronises sends thousands of requests, asks for files that
// are not there yet, and the addresses contain any name people give to files.

// cloudFilesRe is where OpenCloud answers only those who are logged in (or
// have a public link): files, spaces, uploads.
var cloudFilesRe = regexp.MustCompile(`^/(remote\.php/|dav/|webdav/|data(/|$)|graph/|archiver(/|$)|ocs/v[12]\.php/apps/)`)

const cloudLogin = "/signin/v1/identifier/_/logon"

// cloudUser: a request from somebody OpenCloud let in. Without a valid login
// it answers 401 there, also for files that do not exist.
func (r Request) cloudUser() bool {
	switch r.Status {
	case 0, 400, 401, 403, 429:
		return false
	}
	return r.Status < 500 && cloudFilesRe.MatchString(r.Path)
}

// cloudEvents corrects the offences of a request to OpenCloud. It answers 204
// to a wrong password and 200 to a good one, and does not limit the attempts.
func (r Request) cloudEvents(evs []Event) []Event {
	if cloudFilesRe.MatchString(r.Path) {
		evs = slices.DeleteFunc(evs, func(e Event) bool { return e.Rule == "web_probe" || e.Rule == "web_scan" })
	}
	if r.Method == "POST" && r.Path == cloudLogin && r.Status == 204 && len(evs) > 0 {
		e := evs[0]
		e.Rule, e.Distinct = "web_login", ""
		evs = append(evs, e)
	}
	return evs
}

// isCloud reports whether a site is an OpenCloud.
func (e *Engine) isCloud(slug string) bool {
	if e.Clouds == nil || slug == "" {
		return false
	}
	e.cloudMu.Lock()
	defer e.cloudMu.Unlock()
	if now := time.Now(); now.Sub(e.cloudAt) > time.Minute {
		e.clouds, e.cloudAt = e.Clouds(), now
	}
	return e.clouds[slug]
}
