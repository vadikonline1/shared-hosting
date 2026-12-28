package setup

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestNew(t *testing.T) {
	a, err := New(" Panel.Exemplu.ro ", "tu@exemplu.ro", "parola-lunga-1", "parola-lunga-1")
	if err != nil || a.Hostname != "panel.exemplu.ro" || a.Email != "tu@exemplu.ro" {
		t.Fatalf("%+v %v", a, err)
	}
	if bcrypt.CompareHashAndPassword([]byte(a.PasswordHash), []byte("parola-lunga-1")) != nil {
		t.Error("hash")
	}
	long := strings.Repeat("a", 73)
	for _, c := range [][4]string{
		{"10.0.0.1", "tu@exemplu.ro", "parola-lunga-1", "parola-lunga-1"},
		{"panel", "tu@exemplu.ro", "parola-lunga-1", "parola-lunga-1"},
		{`a.ro";x`, "tu@exemplu.ro", "parola-lunga-1", "parola-lunga-1"},
		{"a.ro", "tu", "parola-lunga-1", "parola-lunga-1"},
		{"a.ro", "Tu <tu@exemplu.ro>", "parola-lunga-1", "parola-lunga-1"},
		{"a.ro", "tu@exemplu.ro\nx=y", "parola-lunga-1", "parola-lunga-1"},
		{"a.ro", "a$(id)@exemplu.ro", "parola-lunga-1", "parola-lunga-1"},
		{"a.ro", "tu@exemplu.ro", "parola-lunga-1", "parola-lunga-2"},
		{"a.ro", "tu@exemplu.ro", "scurta", "scurta"},
		{"a.ro", "tu@exemplu.ro", long, long},
	} {
		if _, err := New(c[0], c[1], c[2], c[3]); err == nil {
			t.Errorf("acceptat: %q", c)
		}
	}
}

func TestWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	if err := (Answers{"a.ro", "t@a.ro", "$2a$x"}).Write(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	fi, _ := os.Stat(p)
	if string(b) != "hostname=a.ro\nemail=t@a.ro\npassword_hash=$2a$x\n" || fi.Mode().Perm() != 0o600 {
		t.Errorf("%q %v", b, fi.Mode())
	}
}

func TestServe(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := Certificate([]net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	done, ended := make(chan struct{}), make(chan error, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.RequestURI()) })
	go func() { ended <- Serve(context.Background(), l, cert, h, done, 0) }()

	// A silent connection must not block the others.
	idle, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Get("http://" + l.Addr().String() + "/?cod=X")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Request.URL.Scheme != "https" || string(b) != "/?cod=X" {
		t.Errorf("%s %q", resp.Request.URL, b)
	}
	close(done)
	if err := <-ended; err != nil {
		t.Error(err)
	}
	if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
		c.Close()
		t.Error("portul a rămas deschis")
	}
}
