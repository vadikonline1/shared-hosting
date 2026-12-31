// Package term is the web terminal: a shell for one site, started as the
// site's own Linux user and shut in its directory.
//
// The panel cannot change user, so a small root service (hpanel-term,
// `hpanel term-daemon`) listens on a Unix socket that only the panel's
// group can open. For each connection it reads one request (domain +
// slug), checks that hp_<slug> is a site user whose home is exactly
// /home/<domain>, and starts `hpanel term-child` in new mount and PID
// namespaces on a pseudo-terminal. The child hides every other site and
// the panel's data behind empty tmpfs mounts, mounts its own /proc (so
// only the session's processes are visible), drops to the site user and
// runs the shell. Nothing about SSH changes: the terminal is only in the
// browser, through the panel's login.
package term

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/siteusers"
)

// Frame types on the socket after the request line.
const (
	FrameData   byte = 0
	FrameResize byte = 1
	maxFrame         = 1 << 20
)

// Request opens a session.
type Request struct {
	Domain string `json:"domain"`
	Slug   string `json:"slug"`
	Cols   uint16 `json:"cols"`
	Rows   uint16 `json:"rows"`
	// Script runs instead of the interactive shell (see Run). It can do no
	// more than what could be typed there.
	Script string `json:"script,omitempty"`
}

// maxScript keeps a request within the daemon's one-line buffer.
const maxScript = 2500

// Validate checks the request (both sides).
func (r Request) Validate() error {
	if len(r.Script) > maxScript || strings.ContainsRune(r.Script, 0) {
		return errors.New("comandă invalidă sau prea lungă")
	}
	return siteusers.Request{Op: "create", Domain: r.Domain, Slug: r.Slug}.Validate()
}

// WriteFrame sends one frame.
func WriteFrame(w io.Writer, typ byte, p []byte) error {
	if len(p) > maxFrame {
		return errors.New("cadru prea mare")
	}
	var h [5]byte
	h[0] = typ
	binary.BigEndian.PutUint32(h[1:], uint32(len(p)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

// ReadFrame reads one frame.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > maxFrame {
		return 0, nil, errors.New("cadru prea mare")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return h[0], p, err
}

// ResizePayload encodes a window size.
func ResizePayload(cols, rows uint16) []byte {
	var b [4]byte
	binary.BigEndian.PutUint16(b[:2], cols)
	binary.BigEndian.PutUint16(b[2:], rows)
	return b[:]
}

// Session is the panel side of one terminal: Read returns the terminal's
// output, Write sends keystrokes.
type Session struct {
	conn net.Conn
	r    *bufio.Reader
}

// Dial opens a session through the root service's socket.
func Dial(socket string, req Request) (*Session, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("serviciul de terminal nu răspunde: %w", err)
	}
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		c.Close()
		return nil, err
	}
	r := bufio.NewReader(c)
	// The service answers one line: "ok" or the error.
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	line, err := r.ReadString('\n')
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return nil, err
	}
	if line != "ok\n" {
		c.Close()
		return nil, errors.New(line[:len(line)-1])
	}
	return &Session{conn: c, r: r}, nil
}

func (s *Session) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *Session) Write(p []byte) (int, error) { return len(p), WriteFrame(s.conn, FrameData, p) }

// Resize changes the window size.
func (s *Session) Resize(cols, rows uint16) error {
	return WriteFrame(s.conn, FrameResize, ResizePayload(cols, rows))
}

func (s *Session) Close() error { return s.conn.Close() }
