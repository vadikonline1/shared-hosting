package mail

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T, dir, name string) (string, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	c, p := filepath.Join(dir, name+"-c"), filepath.Join(dir, name+"-k")
	os.WriteFile(c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return c, p
}

func TestNames(t *testing.T) {
	dir, src := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(dir, "tls"), 0o750)
	trigger := filepath.Join(src, "reload")
	d := &Dir{Path: dir, ReloadTrigger: trigger}
	c, k := testCert(t, src, "a.ro")
	list := []NameCert{{Domain: "a.ro", Names: []string{"mail.a.ro"}, Cert: c, Key: k}}
	if err := d.SyncNames(list); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tls_names")); string(b) != "mail.a.ro: a.ro\n" {
		t.Fatalf("tls_names %q", b)
	}
	// Nothing new: no reload.
	os.Remove(trigger)
	if err := d.SyncNames(list); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(trigger); err == nil {
		t.Fatal("reload without a change")
	}
	// A key of another certificate is refused.
	_, other := testCert(t, src, "b.ro")
	if d.SyncNames([]NameCert{{Domain: "b.ro", Names: []string{"mail.b.ro"}, Cert: c, Key: other}}) == nil {
		t.Fatal("wrong key accepted")
	}

	// Root's side: names and pairs are checked again.
	os.WriteFile(filepath.Join(dir, "tls_names"), []byte("mail.a.ro: a.ro\nx {: a.ro\nmail.c.ro: ../c\nmail.b.ro: b.ro\n"), 0o640)
	for v24, want := range map[bool]string{false: "ssl_cert = <" + dir + "/tls/a.ro.pem", true: "ssl_server_key_file = " + dir + "/tls/a.ro.key"} {
		b, err := dovecotNames(dir, v24)
		if err != nil || !strings.Contains(string(b), want) || strings.Count(string(b), "local_name") != 1 {
			t.Errorf("v24=%v: %v\n%s", v24, err, b)
		}
	}
	if err := d.SyncNames(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "a.ro.key")); err == nil {
		t.Fatal("old key kept")
	}
}

func TestMailboxOptions(t *testing.T) {
	dir := t.TempDir()
	d := &Dir{Path: dir}
	h, _ := HashPassword("parola-foarte-lunga")
	if err := d.Write([]string{"a.ro"}, []Mailbox{
		{Address: "x@a.ro", Hash: h, Forward: []string{"y@b.ro"}, KeepCopy: true, Cc: []string{"c@b.ro"}},
		{Address: "y@a.ro", Hash: h, Forward: []string{"y@b.ro", "z@b.ro"}, Bcc: []string{"d@b.ro"}},
		{Address: "no@a.ro", Hash: h, SendOnly: true, Forward: []string{"y@b.ro"}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{
		"aliases": "x@a.ro: x@a.ro, y@b.ro\ny@a.ro: y@b.ro, z@b.ro\n", "sendonly": "no@a.ro:\n", "mailboxes": "x@a.ro:\ny@a.ro:\n",
		"copies_cc": "x@a.ro: c@b.ro\n", "copies_bcc": "y@a.ro: d@b.ro\n",
	} {
		if b, _ := os.ReadFile(filepath.Join(dir, f)); string(b) != want {
			t.Errorf("%s = %q", f, b)
		}
	}
	if d.Write(nil, []Mailbox{{Address: "x@a.ro", Hash: h, Bcc: []string{"|/bin/sh"}}}, nil) == nil {
		t.Error("pipe accepted")
	}
}
