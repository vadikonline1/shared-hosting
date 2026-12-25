package sftpd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/vadikonline1/shared-hosting/internal/store"
)

// secretIn receives the domain for every secret reported by the server.
var secretIn = make(chan string, 10)

func setup(t *testing.T) (addr, root string, signer ssh.Signer) {
	d := t.TempDir()
	st, err := store.Open(filepath.Join(d, "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	root = filepath.Join(d, "sites")
	os.MkdirAll(filepath.Join(root, "a.ro", "public_html"), 0o755)
	os.WriteFile(filepath.Join(d, "secret"), []byte("secret"), 0o600)
	os.Symlink(filepath.Join(d, "secret"), filepath.Join(root, "a.ro", "public_html", "evil"))

	site := &store.Site{Domain: "a.ro", Slug: "a_ro", Kind: "php"}
	st.CreateSite(site)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ = ssh.NewSignerFromKey(priv)
	hash, _ := bcrypt.GenerateFromPassword([]byte("parola-buna-1"), bcrypt.MinCost)
	st.CreateSFTPUser(&store.SFTPUser{SiteID: site.ID, Username: "deploy", PasswordHash: string(hash),
		AuthorizedKeys: string(ssh.MarshalAuthorizedKey(signer.PublicKey()))})
	st.CreateSFTPUser(&store.SFTPUser{SiteID: site.ID, Username: "tmp-x", PasswordHash: string(hash), Expires: time.Now().Add(3 * time.Second)})
	st.CreateSFTPUser(&store.SFTPUser{SiteID: site.ID, Username: "tmp-old", PasswordHash: string(hash), Expires: time.Now().Add(-time.Second)})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{Store: st, SitesRoot: root, HostKeyPath: filepath.Join(d, "hostkey"), Secret: func(d string) { secretIn <- d }}
	go s.Serve(ctx, ln)
	return ln.Addr().String(), root, signer
}

func dial(t *testing.T, addr string, auth ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "deploy", Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

// A secret written in public_html, or renamed to one, is reported at once;
// other files and places are not.
func TestSecretReported(t *testing.T) {
	addr, _, signer := setup(t)
	c, err := dial(t, addr, ssh.PublicKeys(signer))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cl, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	write := func(p string) {
		f, err := cl.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte("A=1"))
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	reported := func(p string, want bool) {
		t.Helper()
		select {
		case <-secretIn:
			if !want {
				t.Fatalf("%s reported", p)
			}
		case <-time.After(300 * time.Millisecond):
			if want {
				t.Fatalf("%s not reported", p)
			}
		}
	}
	cl.Mkdir("/private_html/x") // no such parent: created
	write("/public_html/a.txt")
	reported("a.txt", false)
	write("/public_html/.env")
	reported(".env", true)
	write("/private_html/x/.env")
	reported("private", false)
	if err := cl.Rename("/public_html/a.txt", "/public_html/prod.env"); err != nil {
		t.Fatal(err)
	}
	reported("prod.env", true)
}

func TestSFTP(t *testing.T) {
	addr, root, signer := setup(t)
	if _, err := dial(t, addr, ssh.Password("gresit")); err == nil {
		t.Fatal("wrong password accepted")
	}
	c, err := dial(t, addr, ssh.PublicKeys(signer))
	if err != nil {
		t.Fatalf("key auth: %v", err)
	}
	defer c.Close()

	// No shell or exec.
	sess, _ := c.NewSession()
	if err := sess.Run("id"); err == nil {
		t.Fatal("exec allowed")
	}
	sess.Close()

	cl, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	f, err := cl.Create("/public_html/index.php")
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("<?php echo 1;"))
	f.Close()
	if b, _ := os.ReadFile(filepath.Join(root, "a.ro", "public_html", "index.php")); string(b) != "<?php echo 1;" {
		t.Fatalf("written = %q", b)
	}
	if err := cl.Rename("/public_html/index.php", "/public_html/i.php"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Mkdir("/public_html/img"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Chmod("/public_html/i.php", 0o4755); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "a.ro", "public_html", "i.php")); fi.Mode()&os.ModeSetuid != 0 {
		t.Fatal("setuid set")
	}
	list, err := cl.ReadDir("/public_html")
	if err != nil || len(list) != 3 {
		t.Fatalf("list = %v %v", list, err)
	}

	// Escapes.
	if _, err := cl.Open("/../../secret"); err == nil {
		t.Fatal("escape with ..")
	}
	if rf, err := cl.Open("/public_html/evil"); err == nil {
		b, _ := io.ReadAll(rf)
		t.Fatalf("symlink escape read %q", b)
	}
	if err := cl.Symlink("/etc/passwd", "/public_html/p"); err == nil {
		t.Fatal("symlink created")
	}
	if _, err := cl.ReadDir("/../"); err != nil {
		t.Fatal(err) // ".." at the root is the root itself
	}
	if err := cl.Remove("/public_html/i.php"); err != nil {
		t.Fatal(err)
	}

	// Password login works too.
	c2, err := dial(t, addr, ssh.Password("parola-buna-1"))
	if err != nil {
		t.Fatalf("password auth: %v", err)
	}
	c2.Close()
}

func TestUsernameAndKeys(t *testing.T) {
	for _, ok := range []string{"deploy", "a_b.c-d"} {
		if !UsernameOK(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "ab", "Root", "1abc", "a b", "a/b", "a@b"} {
		if UsernameOK(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if ValidateKeys("ssh-rsa nu-e-cheie") == nil {
		t.Error("bad key accepted")
	}
}

func TestTemporaryAccount(t *testing.T) {
	addr, _, _ := setup(t)
	cfg := func(user string) *ssh.ClientConfig {
		return &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password("parola-buna-1")}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}
	}
	if _, err := ssh.Dial("tcp", addr, cfg("tmp-old")); err == nil {
		t.Fatal("expired account accepted")
	}
	c, err := ssh.Dial("tcp", addr, cfg("tmp-x"))
	if err != nil {
		t.Fatal(err)
	}
	cl, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.ReadDir("/public_html"); err != nil {
		t.Fatal(err)
	}
	// Cut off at expiry, even with the session open.
	time.Sleep(3500 * time.Millisecond)
	if _, err := cl.ReadDir("/public_html"); err == nil {
		t.Fatal("session still open after expiry")
	}
	if _, err := ssh.Dial("tcp", addr, cfg("tmp-x")); err == nil {
		t.Fatal("login after expiry")
	}
}
