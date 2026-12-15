package mail

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"strconv"
	"strings"
)

// SHA512-CRYPT ($6$), as specified by Ulrich Drepper ("Unix crypt using
// SHA-256 and SHA-512"). Dovecot verifies it through the system crypt(), and
// it is supported by every distribution hpanel runs on.

const itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Rounds used for new hashes. Each IMAP/SMTP login pays for them once.
const hashRounds = 50000

// HashPassword returns a $6$ hash with a random salt.
func HashPassword(pw string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	for i, c := range b {
		salt[i] = itoa64[int(c)%len(itoa64)]
	}
	return sha512Crypt([]byte(pw), string(salt), hashRounds), nil
}

// CheckPassword verifies pw against a $6$ hash.
func CheckPassword(hash, pw string) bool {
	salt, rounds, err := parse6(hash)
	if err != nil {
		return false
	}
	got := sha512Crypt([]byte(pw), salt, rounds)
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
}

func parse6(hash string) (salt string, rounds int, err error) {
	rest, ok := strings.CutPrefix(hash, "$6$")
	if !ok {
		return "", 0, errors.New("nu e un hash $6$")
	}
	rounds = -1
	if r, ok := strings.CutPrefix(rest, "rounds="); ok {
		n, after, found := strings.Cut(r, "$")
		if !found {
			return "", 0, errors.New("hash invalid")
		}
		if rounds, err = strconv.Atoi(n); err != nil {
			return "", 0, err
		}
		rest = after
	}
	salt, _, found := strings.Cut(rest, "$")
	if !found {
		return "", 0, errors.New("hash invalid")
	}
	return salt, rounds, nil
}

// sha512Crypt computes the hash. rounds < 0 means the default (5000, not
// written in the output).
func sha512Crypt(pw []byte, salt string, rounds int) string {
	custom := rounds >= 0
	switch {
	case !custom:
		rounds = 5000
	case rounds < 1000:
		rounds = 1000
	case rounds > 999999999:
		rounds = 999999999
	}
	if len(salt) > 16 {
		salt = salt[:16]
	}
	s := []byte(salt)

	alt := sha512.New()
	alt.Write(pw)
	alt.Write(s)
	alt.Write(pw)
	B := alt.Sum(nil)

	a := sha512.New()
	a.Write(pw)
	a.Write(s)
	i := len(pw)
	for ; i > 64; i -= 64 {
		a.Write(B)
	}
	a.Write(B[:i])
	for i = len(pw); i > 0; i >>= 1 {
		if i&1 != 0 {
			a.Write(B)
		} else {
			a.Write(pw)
		}
	}
	A := a.Sum(nil)

	dp := sha512.New()
	for range len(pw) {
		dp.Write(pw)
	}
	DP := dp.Sum(nil)
	P := make([]byte, 0, len(pw))
	for len(P) < len(pw) {
		n := min(64, len(pw)-len(P))
		P = append(P, DP[:n]...)
	}

	ds := sha512.New()
	for range 16 + int(A[0]) {
		ds.Write(s)
	}
	DS := ds.Sum(nil)
	S := DS[:len(s)]

	C := A
	for r := range rounds {
		h := sha512.New()
		if r&1 != 0 {
			h.Write(P)
		} else {
			h.Write(C)
		}
		if r%3 != 0 {
			h.Write(S)
		}
		if r%7 != 0 {
			h.Write(P)
		}
		if r&1 != 0 {
			h.Write(C)
		} else {
			h.Write(P)
		}
		C = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString("$6$")
	if custom {
		out.WriteString("rounds=" + strconv.Itoa(rounds) + "$")
	}
	out.WriteString(salt + "$")
	b64 := func(b2, b1, b0 byte, n int) {
		w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for range n {
			out.WriteByte(itoa64[w&0x3f])
			w >>= 6
		}
	}
	for _, t := range [][3]int{
		{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48},
		{28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13},
		{56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41},
	} {
		b64(C[t[0]], C[t[1]], C[t[2]], 4)
	}
	b64(0, 0, C[63], 2)
	return out.String()
}
