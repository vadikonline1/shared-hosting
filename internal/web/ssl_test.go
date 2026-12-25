package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/ssl"
)

// testCert is a self-signed certificate that claims to come from org.
func testCert(org string, from time.Time, life time.Duration, hosts ...string) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: hosts, NotBefore: from, NotAfter: from.Add(life),
		Subject: pkix.Name{Organization: []string{org}}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func sslEnv(t *testing.T) *env {
	e := newEnv(t)
	e.srv.Sites.ACMEEmail = "admin@host.ro"
	e.hosts = map[string]string{"panel.host.ro": ""}
	e.login()
	e.post("/sites", url.Values{"domain": {"shop.ro"}, "kind": {"static"}})
	return e
}

func TestSSLFallbackAndSettings(t *testing.T) {
	e := sslEnv(t)
	e.ssl.fail = map[string]error{ssl.LetsEncrypt: errors.New("Let's Encrypt: rateLimited")}
	if _, body := e.post("/sites/1/ssl", url.Values{}); !strings.Contains(body, "ZeroSSL") {
		t.Fatal("issuer not shown")
	}
	if !slices.Equal(e.ssl.calls, []string{ssl.LetsEncrypt, ssl.ZeroSSL}) || e.ssl.opt.Email != "admin@host.ro" {
		t.Fatalf("%v %+v", e.ssl.calls, e.ssl.opt)
	}

	e.get("/settings")
	if _, body := e.post("/settings", url.Values{"section": {"ssl"}, "ssl_ca": {"evil"}}); !strings.Contains(body, "necunoscută") {
		t.Fatal("unknown authority accepted")
	}
	if _, body := e.post("/settings", url.Values{"section": {"ssl"}, "ssl_ca": {"zerossl"}, "ssl_email": {"--x"}}); !strings.Contains(body, "invalidă") {
		t.Fatal("bad e-mail accepted")
	}
	if _, body := e.post("/settings", url.Values{"section": {"ssl"}, "ssl_ca": {"letsencrypt"}, "ssl_email": {"me@x.ro"}}); !strings.Contains(body, "me@x.ro") {
		t.Fatal("settings not shown")
	}
	// Only one authority now: its failure is reported and shown.
	e.ssl.calls = nil
	_, body := e.post("/sites/1/ssl", url.Values{"from": {"settings"}})
	if !strings.Contains(body, "Ultima încercare a eșuat: Let&#39;s Encrypt: rateLimited") || !strings.Contains(body, "Certificate SSL") {
		t.Fatal("failure not shown in Settings")
	}
	if !slices.Equal(e.ssl.calls, []string{ssl.LetsEncrypt}) || !e.ssl.opt.Force || e.ssl.opt.Email != "me@x.ro" {
		t.Fatalf("%v %+v", e.ssl.calls, e.ssl.opt)
	}

	e.post("/sites/1/delete", url.Values{"confirm": {"shop.ro"}})
	if !slices.Contains(e.ssl.forgot, "shop.ro") {
		t.Fatal("renewals of a deleted site not stopped")
	}
}

func TestSSLSkipsHostsWithoutDNS(t *testing.T) {
	e := sslEnv(t)
	e.hosts["www.shop.ro"] = ""
	if _, body := e.post("/sites/1/ssl", url.Values{}); !strings.Contains(body, "Fără www.shop.ro") {
		t.Fatal("skipped name not reported")
	}
	if !slices.Equal(e.ssl.domains, []string{"shop.ro"}) {
		t.Fatalf("%v", e.ssl.domains)
	}
	// Its DNS appears: the certificate is extended by itself, once.
	delete(e.hosts, "www.shop.ro")
	e.srv.Sites.CheckSSL(context.Background())
	e.srv.Sites.CheckSSL(context.Background())
	if len(e.ssl.calls) != 2 || !slices.Equal(e.ssl.domains, []string{"shop.ro", "www.shop.ro"}) {
		t.Fatalf("%v %v", e.ssl.calls, e.ssl.domains)
	}
	e.hosts["shop.ro"] = ""
	if _, body := e.post("/sites/1/ssl", url.Values{}); !strings.Contains(body, "nu are înregistrare DNS") || len(e.ssl.calls) != 2 {
		t.Fatal("domain without DNS sent to the authority")
	}
}

func TestSSLAuto(t *testing.T) {
	e := sslEnv(t)
	m, ctx := e.srv.Sites, context.Background()
	var notes []string
	m.Notify = func(s, _ string) { notes = append(notes, s) }

	e.hosts["shop.ro"] = "198.51.100.1" // a proxy, or not moved here yet
	m.CheckSSL(ctx)
	e.post("/settings", url.Values{"section": {"ssl"}, "ssl_ca": {"letsencrypt"}}) // automatic off
	delete(e.hosts, "shop.ro")
	m.CheckSSL(ctx)
	if len(e.ssl.calls) != 0 {
		t.Fatalf("issued: %v", e.ssl.calls)
	}

	e.post("/settings", url.Values{"section": {"ssl"}, "ssl_ca": {"letsencrypt"}, "ssl_auto": {"1"}})
	e.ssl.fail = map[string]error{ssl.LetsEncrypt: errors.New("nope")}
	m.CheckSSL(ctx)
	m.CheckSSL(ctx) // waits after a failure
	if len(e.ssl.calls) != 1 {
		t.Fatalf("no pause after a failure: %v", e.ssl.calls)
	}
	e.ssl.fail = nil
	retry := func() { m.SaveSSLSettings("letsencrypt", "", true); m.CheckSSL(ctx) }
	retry()
	if site, _ := e.srv.Store.Site(1); !site.SSL {
		t.Fatal("not issued")
	}
	m.CheckSSL(ctx)
	if len(e.ssl.calls) != 2 {
		t.Fatalf("good certificate issued again: %v", e.ssl.calls)
	}

	// Close to expiry: renewed, and the admin hears about repeated failures.
	cert, _ := m.OLS.CertPaths("shop.ro")
	os.WriteFile(cert, testCert("Let's Encrypt", time.Now().Add(-70*24*time.Hour), 90*24*time.Hour, "shop.ro", "www.shop.ro"), 0o600)
	e.ssl.fail = map[string]error{ssl.LetsEncrypt: errors.New("nope")}
	retry()
	retry()
	if len(notes) != 0 {
		t.Fatalf("notified too early: %v", notes)
	}
	retry()
	retry()
	if len(notes) != 1 || !strings.Contains(notes[0], "shop.ro") {
		t.Fatalf("notes: %v", notes)
	}
	e.ssl.fail = nil
	retry()
	if !e.ssl.opt.Force || m.Certs()[1].Low() || m.Certs()[1].State.Error != "" {
		t.Fatalf("not renewed: %+v", m.Certs()[1])
	}
	if b, _ := os.ReadFile(filepath.Join(e.conf, "main.conf")); !strings.Contains(string(b), "site_shop_ro") {
		t.Fatal("config")
	}
}
