// Package gate keeps robots and scripts away from a site that anyone could
// take over, while the people who use it still get in. The web server answers
// everybody with a page that makes the browser do a small calculation; the
// panel checks it and gives a cookie, which the web server lets through.
//
// It stops programs that only send requests, as nearly all mass attacks do,
// not somebody who drives a real browser. That is why it is only for a while.
package gate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

const (
	// Path is where the panel answers on a guarded site.
	Path   = "/.well-known/hpanel-gate/"
	Cookie = "hpanel_gate"

	// Work is how many leading zero bits an answer needs: well under a
	// second in a browser.
	Work = 16
	// answerTime is how long a question can be answered.
	answerTime = 3 * time.Minute
)

// Page asks the browser for the calculation.
//
//go:embed gate.html
var Page string

// NewKey is a site's secret.
func NewKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func mac(key, what string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(what))
	return hex.EncodeToString(h.Sum(nil))[:40]
}

// Day changes when the cookies do.
func Day(t time.Time) int64 { return t.Unix() / 86400 }

func value(key string, day int64) string { return mac(key, "cookie|"+strconv.FormatInt(day, 10)) }

// Value is the cookie given out now.
func Value(key string, now time.Time) string { return value(key, Day(now)) }

// Values are the cookies the web server accepts: yesterday's, and already
// tomorrow's, so that nobody is stopped while its configuration changes.
func Values(key string, now time.Time) []string {
	d := Day(now)
	return []string{value(key, d-1), value(key, d), value(key, d+1)}
}

// Question is what a visitor of a host must answer.
func Question(key, host string, now time.Time) string {
	t := strconv.FormatInt(now.Unix(), 10)
	return t + "." + mac(key, "question|"+host+"|"+t)
}

// Check reports whether the answer fits a question asked not long ago.
func Check(key, host, question, answer string, now time.Time) bool {
	t, _, _ := strings.Cut(question, ".")
	at, err := strconv.ParseInt(t, 10, 64)
	if err != nil || len(answer) > 20 {
		return false
	}
	asked := time.Unix(at, 0)
	if now.Before(asked) || now.Sub(asked) > answerTime || !hmac.Equal([]byte(question), []byte(Question(key, host, asked))) {
		return false
	}
	h := sha256.Sum256([]byte(question + ":" + answer))
	return bits.LeadingZeros32(uint32(h[0])<<24|uint32(h[1])<<16|uint32(h[2])<<8|uint32(h[3])) >= Work
}

// Rules are the rewrite rules that come first on a guarded site. Who has no
// cookie is sent to the panel, never to an error page of the web server: the
// site's own .htaccess would be asked about that and could run its code. open
// are more paths that the panel answers.
func Rules(values []string, open ...string) string {
	if len(values) == 0 {
		return ""
	}
	paths := append([]string{"/.well-known/acme-challenge/", Path}, open...)
	for i, p := range paths {
		paths[i] = strings.ReplaceAll(p, ".", `\.`)
	}
	return `RewriteRule ^(` + strings.Join(paths, "|") + `) - [L]
RewriteCond %{HTTP_COOKIE} !(^|;\s*)` + Cookie + `=(` + strings.Join(values, "|") + `)(;|$)
RewriteRule ^ ` + Path + ` [L]`
}
