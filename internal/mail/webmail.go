package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"path/filepath"
)

// The file "webmail" is a second Dovecot passwd-file: temporary passwords for
// mailboxes opened from the panel. They work next to the mailbox's own
// password, and only from this server (allow_nets), where the webmail runs.

// WebmailLogin is one temporary password.
type WebmailLogin struct {
	Address string
	Hash    string // from NewWebmailPassword
}

// WebmailPasswordPrefix starts every temporary password:
// install/webmail/open.php takes no others.
const WebmailPasswordPrefix = "hp1-"

// NewWebmailPassword makes a random password and its hash. Every request of
// the webmail logs in again and the password has 256 random bits, so the hash
// is a cheap one.
func NewWebmailPassword() (pw, hash string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	for i, c := range salt {
		salt[i] = itoa64[int(c)%len(itoa64)]
	}
	pw = WebmailPasswordPrefix + base64.RawURLEncoding.EncodeToString(b)
	return pw, sha512Crypt([]byte(pw), string(salt), 1000)
}

// WriteWebmail replaces the temporary passwords.
func (d *Dir) WriteWebmail(logins []WebmailLogin) error {
	var b bytes.Buffer
	for _, l := range logins {
		if err := ValidAddress(l.Address); err != nil {
			return err
		}
		if err := line(l.Hash); err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s:%s::::::allow_nets=127.0.0.1/32\n", l.Address, l.Hash)
	}
	return writeFile(filepath.Join(d.Path, "webmail"), b.Bytes())
}
