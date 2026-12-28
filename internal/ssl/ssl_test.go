package ssl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAcme records its arguments and fails the way acme.sh does when FAIL
// exists next to it.
const fakeAcme = `#!/bin/sh
echo "$@" >> "$(dirname "$0")/args"
if [ -e "$(dirname "$0")/FAIL" ]; then
  echo "[Fri Dec 25 20:00:00 UTC 2026] Using CA: x"
  echo "[Fri Dec 25 20:00:01 UTC 2026] shop.ro: Invalid status. Verification error details: 203.0.113.9: Invalid response: 404"
  echo "[Fri Dec 25 20:00:01 UTC 2026] Please add '--debug' or '--log' to see more information."
  exit 1
fi
`

func TestIssue(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "acme.sh"), []byte(fakeAcme), 0o755)
	a := &AcmeSh{Home: d, Email: "a@x.ro", ChallengeDir: "/srv/acme/.well-known/acme-challenge", ReloadCmd: "true"}
	issue := func(o Options) (string, error) {
		os.Remove(filepath.Join(d, "args"))
		err := a.Issue(context.Background(), []string{"shop.ro", "www.shop.ro"}, filepath.Join(d, "c/f.pem"), filepath.Join(d, "c/k.pem"), o)
		b, _ := os.ReadFile(filepath.Join(d, "args"))
		return string(b), err
	}
	args, err := issue(Options{})
	if err != nil || !strings.Contains(args, "--server letsencrypt") || !strings.Contains(args, "-w /srv/acme ") || strings.Contains(args, "--force") || strings.Contains(args, "ec-256") {
		t.Fatalf("%v: %s", err, args)
	}
	args, err = issue(Options{CA: ZeroSSL, Email: "b@x.ro", Force: true})
	if err != nil || !strings.Contains(args, "--server zerossl") || !strings.Contains(args, "-m b@x.ro") || !strings.Contains(args, "--force") {
		t.Fatalf("%v: %s", err, args)
	}
	os.WriteFile(filepath.Join(d, "FAIL"), nil, 0o600)
	_, err = issue(Options{})
	if err == nil || err.Error() != "Let's Encrypt: shop.ro: Invalid status. Verification error details: 203.0.113.9: Invalid response: 404" {
		t.Fatalf("reason: %v", err)
	}
	if got := reason(context.Background(), "", errors.New("exit status 1")); got != "exit status 1" {
		t.Fatal(got)
	}
}

// After a DNS record it couldn't add, acme.sh retries nonsense for minutes.
func TestIssueStopsWhenLost(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "acme.sh"), []byte(`#!/bin/sh
echo "[Fri Dec 25 20:00:00 UTC 2026] Error adding TXT record to domain: _acme-challenge.shop.ro"
echo "[Fri Dec 25 20:00:00 UTC 2026] Please refer to https://curl.haxx.se/libcurl/c/libcurl-errors.html for error code: 3"
printf "[Fri Dec 25 20:00:00 UTC 2026] Cannot make POST"
sleep 0.2
echo " request to , let's try again. Sleeping for 2 seconds. (1/20)"
exec sleep 25
`), 0o755)
	a := &AcmeSh{Home: d}
	start := time.Now()
	err := a.Issue(context.Background(), []string{"shop.ro", "*.shop.ro"}, filepath.Join(d, "f"), filepath.Join(d, "k"), Options{CloudflareToken: "x"})
	if err == nil || err.Error() != "Let's Encrypt: Error adding TXT record to domain: _acme-challenge.shop.ro" || time.Since(start) > 20*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestForget(t *testing.T) {
	d := t.TempDir()
	a := &AcmeSh{Home: d}
	os.MkdirAll(filepath.Join(d, "data", "shop.ro_ecc"), 0o700)
	if err := a.Forget("shop.ro"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d, "data", "shop.ro_ecc")); err == nil {
		t.Fatal("still there")
	}
	for _, bad := range []string{"", "..", "../x", "a/b"} {
		if a.Forget(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInfo(t *testing.T) {
	now := time.Now()
	i := &Info{Hosts: []string{"x.ro", "*.x.ro"}, NotBefore: now.Add(-40 * 24 * time.Hour), NotAfter: now.Add(24 * 24 * time.Hour)}
	if i.Due(now) || !i.Due(now.Add(4*24*time.Hour)) {
		t.Fatal("a 64-day certificate is due at about 21 days left")
	}
	for h, want := range map[string]bool{"x.ro": true, "www.x.ro": true, "a.b.x.ro": false, "y.ro": false} {
		if i.Covers(h) != want {
			t.Errorf("Covers(%s) = %v", h, !want)
		}
	}
}
