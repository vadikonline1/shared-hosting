package certscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func cert(t *testing.T, name string, ca bool) (der, crt, key []byte) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func TestScan(t *testing.T) {
	root := t.TempDir()
	put := func(p string, b []byte) {
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, a, akey := cert(t, "a.ro", false)
	put("nginx/a.crt", a)
	put("mail/a.pem", append(akey, a...)) // the same, key first
	der, _, _ := cert(t, "der.ro\x1b[31m", false)
	put("x/d.cer", der)
	_, ca, cakey := cert(t, "trust list", true)
	put("trust/ca.crt", ca)
	_, own, ownkey := cert(t, "own.ro", true) // self-signed by hand, "CA:TRUE" as openssl does
	put("own/server.crt", own)
	put("own/server.key", ownkey)
	put("keys/only.pem", cakey)
	put("bad/x.pem", []byte("-----BEGIN CERTIFICATE-----\nzz\n-----END CERTIFICATE-----\n"))
	put("bad/big.pem", make([]byte, maxFile+1))
	put("node_modules/n.pem", a)
	put("panel/p.pem", a)
	_, le, _ := cert(t, "le.ro", false)
	put("archive/le1.pem", le)
	os.MkdirAll(filepath.Join(root, "live"), 0o755)
	os.Symlink(filepath.Join(root, "archive/le1.pem"), filepath.Join(root, "live/cert.pem"))
	os.Symlink("/dev/zero", filepath.Join(root, "live/zero.pem"))
	if err := syscall.Mkfifo(filepath.Join(root, "live/pipe.pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	s := &Scanner{Roots: []string{root, "/does/not/exist"}, Skip: []string{filepath.Join(root, "panel"), filepath.Join(root, "archive")}}
	out := filepath.Join(root, "certs.json")
	if err := s.Scan(context.Background()).Write(out); err != nil {
		t.Fatal(err)
	}
	r, err := Load(out)
	if err != nil || r.Truncated {
		t.Fatal(err, r.Truncated)
	}
	var got []string
	for _, c := range r.Certs {
		got = append(got, c.Name)
		if c.Name == "a.ro" && len(c.Paths) != 2 || !c.SelfSigned || c.NotAfter.IsZero() {
			t.Fatalf("%+v", c)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"a.ro", "der.ro[31m", "le.ro", "own.ro"}) {
		t.Fatalf("%q", got)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o640 {
		t.Fatal(fi.Mode())
	}
}
