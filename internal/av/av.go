// Package av scans files with ClamAV's clamd over its INSTREAM command:
// the panel streams the bytes, so clamd needs no access to site files.
package av

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Scanner talks to clamd at Addr ("127.0.0.1:3310" or a unix socket path).
// A nil Scanner or empty Addr means antivirus is off.
type Scanner struct {
	Addr    string
	Timeout time.Duration
}

// ErrInfected is returned (wrapped in *Infected) for a positive scan.
var ErrInfected = errors.New("fișier infectat")

type Infected struct{ Name, Signature string }

func (i *Infected) Error() string {
	return fmt.Sprintf("%s: %s (%s), fișierul a fost șters", ErrInfected, i.Name, i.Signature)
}
func (i *Infected) Unwrap() error { return ErrInfected }

func (s *Scanner) On() bool { return s != nil && s.Addr != "" }

func (s *Scanner) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	if strings.HasPrefix(s.Addr, "/") {
		return d.DialContext(ctx, "unix", s.Addr)
	}
	return d.DialContext(ctx, "tcp", s.Addr)
}

// Ping checks that clamd answers.
func (s *Scanner) Ping(ctx context.Context) error {
	c, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("zPING\x00")); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString(0)
	if err != nil && line == "" {
		return err
	}
	if strings.TrimRight(line, "\x00\n") != "PONG" {
		return fmt.Errorf("clamd: %q", line)
	}
	return nil
}

// Scan streams r to clamd. It returns nil when clean, *Infected when a
// signature matched, or another error (clamd unavailable, file too big).
func (s *Scanner) Scan(ctx context.Context, name string, r io.Reader) error {
	if !s.On() {
		return nil
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := s.dial(ctx)
	if err != nil {
		return fmt.Errorf("antivirus indisponibil: %w", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write([]byte("zINSTREAM\x00")); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	var size [4]byte
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(size[:], uint32(n))
			if _, err := c.Write(size[:]); err != nil {
				return clamdClosed(c, err)
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return clamdClosed(c, err)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	binary.BigEndian.PutUint32(size[:], 0)
	if _, err := c.Write(size[:]); err != nil {
		return clamdClosed(c, err)
	}
	line, err := bufio.NewReader(c).ReadString(0)
	if err != nil && line == "" {
		return fmt.Errorf("antivirus: %w", err)
	}
	return parse(name, line)
}

// clamdClosed reads clamd's reason when it stops a stream early (e.g.
// "INSTREAM size limit exceeded").
func clamdClosed(c net.Conn, err error) error {
	line, _ := bufio.NewReader(c).ReadString(0)
	if line = strings.TrimRight(line, "\x00\n"); line != "" {
		return fmt.Errorf("antivirus: %s", line)
	}
	return fmt.Errorf("antivirus: %w", err)
}

func parse(name, line string) error {
	line = strings.TrimRight(line, "\x00\n")
	// "stream: OK", "stream: Eicar-Test-Signature FOUND", "... ERROR"
	_, res, _ := strings.Cut(line, ": ")
	switch {
	case res == "OK":
		return nil
	case strings.HasSuffix(res, " FOUND"):
		return &Infected{Name: name, Signature: strings.TrimSuffix(res, " FOUND")}
	default:
		return fmt.Errorf("antivirus: %s", line)
	}
}
