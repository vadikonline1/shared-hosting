// Package setup is the first-run configuration: the answers of the one-time
// page the installer opens on port 8080, and the server that shows it.
package setup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/validate"
)

// Answers are checked values: the installer writes them into shell and
// config files. The password itself is never stored.
type Answers struct {
	Hostname, Email, PasswordHash string
}

var emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+$`)

func New(hostname, email, password, again string) (Answers, error) {
	var a Answers
	host, err := validate.Domain(hostname)
	if err != nil {
		return a, errors.New("Adresa panelului nu e un domeniu valid (exemplu: panel.exemplu.ro).")
	}
	email = strings.TrimSpace(email)
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || !emailRe.MatchString(email) {
		return a, errors.New("Adresa de e-mail nu e validă.")
	}
	if _, err := validate.Domain(email[strings.LastIndex(email, "@")+1:]); err != nil {
		return a, errors.New("Adresa de e-mail nu e validă.")
	}
	if password != again {
		return a, errors.New("Parolele nu sunt la fel.")
	}
	if strings.ContainsAny(password, "\r\n\x00") || len(password) > 72 {
		return a, errors.New("Parola poate avea cel mult 72 de caractere.")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return a, fmt.Errorf("Parola nu e bună: %w.", err)
	}
	return Answers{Hostname: host, Email: email, PasswordHash: hash}, nil
}

// Write stores the answers for the installer, readable only by root. They
// stay there until the admin account exists, so an installation that stopped
// half way does not ask again.
func (a Answers) Write(path string) error {
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "hostname=%s\nemail=%s\npassword_hash=%s\n", a.Hostname, a.Email, a.PasswordHash)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// NewCode returns the one-time code of the page (50 random bits).
func NewCode() string {
	b := make([]byte, 10)
	rand.Read(b)
	s := base32.StdEncoding.EncodeToString(b)[:10]
	return s[:5] + "-" + s[5:]
}

func NormalizeCode(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToUpper(strings.TrimSpace(s)))
}

// HostOnly drops the port of a Host header.
func HostOnly(h string) string {
	host, _, err := net.SplitHostPort(h)
	if err != nil {
		return h
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// Certificate makes a self-signed certificate that lives only in memory. The
// fingerprint is shown in the terminal, to compare with the browser's.
func Certificate(ips []net.IP) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "hpanel setup"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, fmt.Sprintf("% X", sha256.Sum256(der)), nil
}

// Serve answers HTTPS on l until done is closed or ctx ends. Plain HTTP on the
// same port is only redirected, so http://IP:8080 works too and the password
// never travels in clear. After done it stays for linger, so the browser can
// load the last page's files, then the port closes.
func Serve(ctx context.Context, l net.Listener, cert tls.Certificate, h http.Handler, done <-chan struct{}, linger time.Duration) error {
	secure, plain := newConnQueue(l.Addr()), newConnQueue(l.Addr())
	quiet := log.New(io.Discard, "", 0) // the self-signed certificate is refused at first by every browser
	srv := &http.Server{Handler: h, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute, ErrorLog: quiet,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	red := &http.Server{ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, ErrorLog: quiet,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusTemporaryRedirect)
		})}
	go srv.ServeTLS(secure, "", "")
	go red.Serve(plain)
	failed := make(chan error, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				failed <- err
				return
			}
			go sort(c, secure, plain)
		}
	}()
	var err error
	select {
	case <-done:
		time.Sleep(linger)
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-failed:
	}
	l.Close()
	srv.Close()
	red.Close()
	return err
}

// sort looks at the first byte: 0x16 starts a TLS handshake.
func sort(c net.Conn, secure, plain *connQueue) {
	b := make([]byte, 1)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	q := plain
	if b[0] == 0x16 {
		q = secure
	}
	q.add(&peeked{Conn: c, first: b})
}

type peeked struct {
	net.Conn
	first []byte
}

func (p *peeked) Read(b []byte) (int, error) {
	if len(p.first) > 0 && len(b) > 0 {
		n := copy(b, p.first)
		p.first = p.first[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// connQueue is a net.Listener fed by sort.
type connQueue struct {
	conns  chan net.Conn
	closed chan struct{}
	addr   net.Addr
}

func newConnQueue(a net.Addr) *connQueue {
	return &connQueue{conns: make(chan net.Conn), closed: make(chan struct{}), addr: a}
}

func (q *connQueue) add(c net.Conn) {
	select {
	case q.conns <- c:
	case <-q.closed:
		c.Close()
	}
}

func (q *connQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.conns:
		return c, nil
	case <-q.closed:
		return nil, net.ErrClosed
	}
}

func (q *connQueue) Close() error {
	select {
	case <-q.closed:
	default:
		close(q.closed)
	}
	return nil
}

func (q *connQueue) Addr() net.Addr { return q.addr }
