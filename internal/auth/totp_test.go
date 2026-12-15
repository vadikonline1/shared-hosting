package auth

import (
	"encoding/base32"
	"testing"
	"time"
)

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 appendix B, SHA1 seed "12345678901234567890" (8 digits there;
	// the last 6 digits are the 6-digit code).
	key := []byte("12345678901234567890")
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got := totpCode(key, ts/30); got != want {
			t.Errorf("t=%d: %s want %s", ts, got, want)
		}
		step, ok := CheckTOTP(secret, want, time.Unix(ts, 0), 0)
		if !ok || step != ts/30 {
			t.Errorf("t=%d: check failed", ts)
		}
		if _, ok := CheckTOTP(secret, want, time.Unix(ts, 0), step); ok {
			t.Errorf("t=%d: replay accepted", ts)
		}
		if _, ok := CheckTOTP(secret, want, time.Unix(ts+120, 0), 0); ok {
			t.Errorf("t=%d: stale code accepted", ts)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, stored := NewRecoveryCodes()
	if len(codes) != 8 || RecoveryLeft(stored) != 8 {
		t.Fatal(codes, stored)
	}
	rest, ok := UseRecoveryCode(stored, codes[3])
	if !ok || RecoveryLeft(rest) != 7 {
		t.Fatal("use failed")
	}
	if _, ok := UseRecoveryCode(rest, codes[3]); ok {
		t.Fatal("reused")
	}
	if _, ok := UseRecoveryCode(rest, "nimic-aici"); ok {
		t.Fatal("bad code accepted")
	}
}
