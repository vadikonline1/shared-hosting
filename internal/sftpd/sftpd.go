// Package sftpd is hpanel's built-in SFTP server.
//
// Accounts are virtual (stored in the panel database), not Linux users, so
// creating one needs no root. Each account is locked to its site directory
// through os.Root; shell, exec, port forwarding and symlinks are refused.
// The server runs inside the panel process as the unprivileged hpanel user,
// so files are written exactly like the web file manager writes them.
package sftpd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/vadikonline1/shared-hosting/internal/av"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/guard"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type Server struct {
	Store       *store.Store
	SitesRoot   string
	HostKeyPath string
	// Guard, when set, shares failures and bans with the panel login.
	Guard *guard.Guard
	// AV scans every file written over SFTP after it is closed; an
	// infected file is deleted and reported through Notify.
	AV     *av.Scanner
	Notify func(subject, body string)
	// Secret, when set, runs after a secret (files.SecretReason) was put in
	// the public_html of a site.
	Secret func(domain string)

	mu       sync.Mutex
	failures map[string][]time.Time
	conns    map[string]int
}

const (
	maxConnsPerIP = 10
	maxFailures   = 5
	failWindow    = 10 * time.Minute
)

// HostKey loads the ed25519 host key, creating it on first use.
func HostKey(path string) (ssh.Signer, error) {
	if b, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(b)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "hpanel sftp host key")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func (s *Server) blocked(ip string, password bool) bool {
	if s.Guard != nil {
		if password {
			return s.Guard.Attempt(ip, "sftp") != nil
		}
		return s.Guard.Check(ip) != nil
	}
	return s.limited(ip)
}

func (s *Server) failed(ip string) {
	if s.Guard != nil {
		s.Guard.Fail(ip, "sftp")
		return
	}
	s.fail(ip)
}

func (s *Server) limited(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-failWindow)
	var keep []time.Time
	for _, t := range s.failures[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	s.failures[ip] = keep
	return len(keep) >= maxFailures
}

func (s *Server) fail(ip string) {
	s.mu.Lock()
	s.failures[ip] = append(s.failures[ip], time.Now())
	s.mu.Unlock()
}

func ipOf(a net.Addr) string {
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

var errAuth = errors.New("autentificare eșuată")

func (s *Server) config(signer ssh.Signer) *ssh.ServerConfig {
	perms := func(u *store.SFTPUser, domain string) *ssh.Permissions {
		p := &ssh.Permissions{Extensions: map[string]string{"site": domain}}
		if !u.Expires.IsZero() {
			p.Extensions["expires"] = strconv.FormatInt(u.Expires.Unix(), 10)
		}
		return p
	}
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  4,
		ServerVersion: "SSH-2.0-hpanel",
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			ip := ipOf(c.RemoteAddr())
			if s.blocked(ip, true) {
				return nil, errAuth
			}
			u, domain, err := s.Store.SFTPUserByName(c.User())
			if err != nil || u.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), pw) != nil {
				s.failed(ip)
				return nil, errAuth
			}
			if s.Guard != nil {
				s.Guard.Success(ip)
			}
			return perms(u, domain), nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			ip := ipOf(c.RemoteAddr())
			if s.blocked(ip, false) {
				return nil, errAuth
			}
			u, domain, err := s.Store.SFTPUserByName(c.User())
			if err == nil && keyAllowed(u.AuthorizedKeys, key) {
				return perms(u, domain), nil
			}
			// Offering a key that isn't listed is normal client behaviour;
			// it does not count as a failed login.
			return nil, errAuth
		},
	}
	cfg.AddHostKey(signer)
	return cfg
}

func keyAllowed(authorized string, key ssh.PublicKey) bool {
	want := key.Marshal()
	rest := []byte(authorized)
	for len(bytes.TrimSpace(rest)) > 0 {
		k, _, _, r, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			return false
		}
		if bytes.Equal(k.Marshal(), want) {
			return true
		}
		rest = r
	}
	return false
}

// ValidateKeys checks authorized_keys text before it is saved.
func ValidateKeys(text string) error {
	rest := []byte(text)
	for len(bytes.TrimSpace(rest)) > 0 {
		_, _, _, r, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			return fmt.Errorf("cheie SSH invalidă: %v", err)
		}
		rest = r
	}
	return nil
}

// Serve accepts connections on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	signer, err := HostKey(s.HostKeyPath)
	if err != nil {
		return err
	}
	s.failures, s.conns = map[string][]time.Time{}, map[string]int{}
	cfg := s.config(signer)
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		ip := ipOf(c.RemoteAddr())
		s.mu.Lock()
		if s.conns[ip] >= maxConnsPerIP {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.conns[ip]++
		s.mu.Unlock()
		go func() {
			defer func() {
				s.mu.Lock()
				s.conns[ip]--
				s.mu.Unlock()
			}()
			s.handle(c, cfg)
		}()
	}
}

func (s *Server) handle(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	_ = c.SetDeadline(time.Time{})
	// A temporary account is cut off when it expires, even mid-session.
	if exp, err := strconv.ParseInt(sc.Permissions.Extensions["expires"], 10, 64); err == nil {
		t := time.AfterFunc(time.Until(time.Unix(exp, 0)), func() { sc.Close() })
		defer t.Stop()
	}
	go ssh.DiscardRequests(reqs) // no port forwarding, no keepalive extras
	domain := sc.Permissions.Extensions["site"]
	root := filepath.Join(s.SitesRoot, domain)
	if filepath.Dir(root) != filepath.Clean(s.SitesRoot) {
		return
	}
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "doar SFTP")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs, root, sc.User())
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request, root, user string) {
	defer ch.Close()
	for req := range reqs {
		if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
			_ = req.Reply(true, nil)
			fm, err := files.Open(root)
			if err != nil {
				log.Printf("sftp %s: %v", user, err)
				return
			}
			h := &handler{fs: fm, srv: s, user: user, site: filepath.Base(root)}
			srv := sftp.NewRequestServer(ch, sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h})
			if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("sftp %s: %v", user, err)
			}
			srv.Close()
			fm.Close()
			return
		}
		// shell, exec, pty-req, env...: refused.
		_ = req.Reply(false, nil)
	}
}

// handler maps SFTP requests onto the site's os.Root.
type handler struct {
	fs         *files.FM
	srv        *Server
	user, site string
}

// errRoot: nothing new may be created directly in the site directory.
var errRoot = errors.New("în directorul principal al site-ului nu se pot crea fișiere: folosește public_html/, private_html/ sau tmp/")

func atRoot(p string) bool { return !strings.Contains(files.Clean(p), "/") }

func (h *handler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	return h.fs.OpenFile(r.Filepath, os.O_RDONLY, 0)
}

func (h *handler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	flags := openFlags(r.Pflags())
	if atRoot(r.Filepath) {
		if _, err := h.fs.Stat(r.Filepath); err != nil {
			return nil, errRoot
		}
	}
	f, err := h.fs.OpenFile(r.Filepath, flags, 0o664)
	if err != nil {
		return nil, err
	}
	return &writtenFile{File: f, h: h, path: files.Clean(r.Filepath)}, nil
}

// writtenFile is checked once the client closes it.
type writtenFile struct {
	*os.File
	h    *handler
	path string
}

func (f *writtenFile) Close() error {
	err := f.File.Close()
	if !f.h.srv.AV.On() {
		f.h.checkSecret(f.path)
		return err
	}
	go func() {
		f.h.scan(f.path)
		f.h.checkSecret(f.path)
	}()
	return err
}

// checkSecret has a secret that arrived in public_html moved at once.
func (h *handler) checkSecret(p string) {
	if h.srv.Secret == nil {
		return
	}
	fm, err := files.Open(filepath.Join(h.srv.SitesRoot, h.site))
	if err != nil {
		return
	}
	defer fm.Close()
	if fm.HasSecret(p) {
		h.srv.Secret(h.site)
	}
}

func (h *handler) scan(p string) {
	fm, err := files.Open(filepath.Join(h.srv.SitesRoot, h.site))
	if err != nil {
		return
	}
	defer fm.Close()
	f, err := fm.Open(p)
	if err != nil {
		return
	}
	err = h.srv.AV.Scan(context.Background(), path.Base(p), f)
	f.Close()
	var inf *av.Infected
	switch {
	case errors.As(err, &inf):
		_ = fm.RemoveOne(p)
		log.Printf("sftp %s: %s infectat (%s), șters", h.user, p, inf.Signature)
		if h.srv.Notify != nil {
			h.srv.Notify("🦠 Fișier infectat blocat: "+h.site, fmt.Sprintf("Fișier: %s\nSemnătură: %s\nÎncărcat prin SFTP de %s. Fișierul a fost șters.", p, inf.Signature, h.user))
		}
	case err != nil:
		log.Printf("sftp %s: scanare %s: %v", h.user, p, err)
	}
}

func openFlags(p sftp.FileOpenFlags) int {
	f := os.O_WRONLY
	if p.Read {
		f = os.O_RDWR
	}
	if p.Append {
		f |= os.O_APPEND
	}
	if p.Creat {
		f |= os.O_CREATE
	}
	if p.Trunc {
		f |= os.O_TRUNC
	}
	if p.Excl {
		f |= os.O_EXCL
	}
	return f
}

func (h *handler) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		return h.setstat(r)
	case "Rename", "PosixRename":
		if atRoot(r.Target) {
			if _, err := h.fs.Stat(r.Target); err != nil {
				return errRoot
			}
		}
		err := h.fs.Rename(r.Filepath, r.Target)
		if err == nil {
			h.checkSecret(r.Target) // many clients upload under a temporary name
		}
		return err
	case "Rmdir", "Remove":
		return h.fs.RemoveOne(r.Filepath)
	case "Mkdir":
		if atRoot(r.Filepath) {
			return errRoot
		}
		return h.fs.Mkdir(r.Filepath)
	case "Link", "Symlink":
		return sftp.ErrSSHFxOpUnsupported
	}
	return sftp.ErrSSHFxOpUnsupported
}

func (h *handler) setstat(r *sftp.Request) error {
	flags, attrs := r.AttrFlags(), r.Attributes()
	if flags.Permissions {
		if err := h.fs.Chmod(r.Filepath, os.FileMode(attrs.Mode)); err != nil {
			return err
		}
	}
	if flags.Size {
		f, err := h.fs.OpenFile(r.Filepath, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		err = f.Truncate(int64(attrs.Size))
		f.Close()
		if err != nil {
			return err
		}
	}
	if flags.Acmodtime {
		if err := h.fs.Chtimes(r.Filepath, time.Unix(int64(attrs.Atime), 0), time.Unix(int64(attrs.Mtime), 0)); err != nil {
			return err
		}
	}
	return nil // uid/gid changes are ignored
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(out []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(out, l[off:])
	if n < len(out) {
		return n, io.EOF
	}
	return n, nil
}

func (h *handler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "List":
		infos, err := h.fs.ReadDir(r.Filepath)
		if err != nil {
			return nil, err
		}
		return listerAt(infos), nil
	case "Stat":
		fi, err := h.fs.Stat(r.Filepath)
		if err != nil {
			return nil, err
		}
		return listerAt{fi}, nil
	case "Readlink":
		return nil, sftp.ErrSSHFxOpUnsupported
	}
	return nil, sftp.ErrSSHFxOpUnsupported
}

// UsernameOK checks an SFTP account name.
func UsernameOK(name string) bool {
	if len(name) < 3 || len(name) > 32 || !(name[0] >= 'a' && name[0] <= 'z') {
		return false
	}
	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789_.-") == ""
}
