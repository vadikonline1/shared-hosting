package sites

import (
	"errors"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/mail"
)

// WebmailLoginTTL is how long a mailbox opened from the panel stays open,
// counted from the last opening.
const WebmailLoginTTL = 8 * time.Hour

// webmailLogins are the temporary passwords of the mailboxes opened from the
// panel. They are only in memory: a restart of the panel ends them.
type webmailLogins struct {
	mu sync.Mutex
	m  map[string]webmailLogin // by address
}

type webmailLogin struct {
	password, hash string
	boxHash        string // the mailbox's own password when it was opened
	until          time.Time
}

// OpenMailbox makes a temporary password that opens a mailbox in the webmail.
// The mailbox's own password isn't known (only its hash) and doesn't change.
func (m *Manager) OpenMailbox(siteID, id int64) (addr, password string, err error) {
	site, err := m.mailSite(siteID)
	if err != nil {
		return "", "", err
	}
	if m.OLS == nil || !m.OLS.WebmailOn() {
		return "", "", errors.New("webmailul nu e instalat pe acest server")
	}
	w := &m.webmail
	w.mu.Lock()
	defer w.mu.Unlock()
	b, err := m.Store.Mailbox(siteID, id) // under the lock: see pruneWebmail
	if err != nil {
		return "", "", err
	}
	addr = b.Local + "@" + site.Domain
	l, ok := w.m[addr]
	if !ok || l.boxHash != b.Hash || !time.Now().Before(l.until) {
		l = webmailLogin{boxHash: b.Hash}
		l.password, l.hash = mail.NewWebmailPassword()
	}
	// Opened again, it keeps its password: the other tabs stay signed in.
	l.until = time.Now().Add(WebmailLoginTTL)
	if w.m == nil {
		w.m = map[string]webmailLogin{}
	}
	w.m[addr] = l
	if err := m.writeWebmail(); err != nil {
		delete(w.m, addr)
		return "", "", err
	}
	time.AfterFunc(WebmailLoginTTL+time.Second, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if err := m.writeWebmail(); err != nil {
			log.Printf("parole temporare webmail: %v", err)
		}
	})
	return addr, l.password, nil
}

// pruneWebmail ends the temporary passwords of mailboxes that are gone or got
// another password since. Called with the mailboxes as they are now.
func (m *Manager) pruneWebmail(boxes []mail.Mailbox) error {
	now := make(map[string]string, len(boxes))
	for _, b := range boxes {
		now[b.Address] = b.Hash
	}
	w := &m.webmail
	w.mu.Lock()
	defer w.mu.Unlock()
	maps.DeleteFunc(w.m, func(addr string, l webmailLogin) bool { return now[addr] != l.boxHash })
	return m.writeWebmail()
}

// writeWebmail drops what expired and writes the rest. webmail.mu is held.
func (m *Manager) writeWebmail() error {
	now := time.Now()
	maps.DeleteFunc(m.webmail.m, func(_ string, l webmailLogin) bool { return !now.Before(l.until) })
	var out []mail.WebmailLogin
	for addr, l := range m.webmail.m {
		out = append(out, mail.WebmailLogin{Address: addr, Hash: l.hash})
	}
	slices.SortFunc(out, func(a, b mail.WebmailLogin) int { return strings.Compare(a.Address, b.Address) })
	return m.Mail.WriteWebmail(out)
}
