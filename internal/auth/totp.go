package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP (RFC 6238): HMAC-SHA1, 30-second steps, 6 digits, which is what
// every authenticator app supports.

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random 160-bit secret, base32 encoded.
func NewTOTPSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b32.EncodeToString(b)
}

// TOTPURI is the otpauth:// URI shown as a QR code.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func totpCode(key []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// TOTPCode returns the code for secret at time t (used by tests).
func TOTPCode(secret string, t time.Time) string {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return ""
	}
	return totpCode(key, t.Unix()/30)
}

// CheckTOTP verifies code at time now, allowing one step of clock drift.
// A code whose step is not after last (the step of the previous accepted
// code) is refused, so a code cannot be replayed. It returns the step to
// store as the new last.
func CheckTOTP(secret, code string, now time.Time, last int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil || len(code) != 6 {
		return 0, false
	}
	step := now.Unix() / 30
	for _, c := range []int64{step - 1, step, step + 1} {
		if c > last && subtle.ConstantTimeCompare([]byte(totpCode(key, c)), []byte(code)) == 1 {
			return c, true
		}
	}
	return 0, false
}

// NewRecoveryCodes returns 8 one-time codes and their stored form (hashes).
func NewRecoveryCodes() (codes []string, stored string) {
	var hashes []string
	for range 8 {
		b := make([]byte, 6)
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		c := strings.ToLower(b32.EncodeToString(b))[:10]
		codes = append(codes, c[:5]+"-"+c[5:])
		hashes = append(hashes, recoveryHash(c))
	}
	return codes, strings.Join(hashes, ",")
}

func recoveryHash(c string) string {
	c = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c), "-", ""))
	h := sha256.Sum256([]byte("hpanel-recovery:" + c))
	return hex.EncodeToString(h[:])
}

// UseRecoveryCode checks code against stored hashes and returns the list
// without it.
func UseRecoveryCode(stored, code string) (string, bool) {
	want := recoveryHash(code)
	var rest []string
	found := false
	for _, h := range strings.Split(stored, ",") {
		if h == "" {
			continue
		}
		if !found && subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			found = true
			continue
		}
		rest = append(rest, h)
	}
	return strings.Join(rest, ","), found
}

// RecoveryLeft counts unused recovery codes.
func RecoveryLeft(stored string) int {
	if stored == "" {
		return 0
	}
	return len(strings.Split(stored, ","))
}
