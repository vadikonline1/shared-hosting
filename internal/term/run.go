package term

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"syscall"
	"time"
)

// Socket is where hpanel-term listens.
const Socket = "/run/hpanel-term/term.sock"

// ExitError is a script that ended with an error.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("comanda s-a încheiat cu codul %d", e.Code) }

// Run runs a script as the site's user, in the same closed session as the
// web terminal, and copies what it prints to out. The script has no input:
// what asks a question gets an end of file.
func Run(ctx context.Context, socket string, req Request, out io.Writer) error {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	mark := "hpanel-" + hex.EncodeToString(b) + ":"
	if req.Script == "" {
		return errors.New("comandă goală")
	}
	req.Script = "(\n" + req.Script + "\n) </dev/null; printf '\\n%s%d\\n' '" + mark + "' $?"
	req.Cols, req.Rows = 200, 50
	s, err := dialWait(ctx, socket, req)
	if err != nil {
		return err
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { s.Close() }) // the daemon kills the session
	defer stop()

	f := &runOutput{out: out, mark: []byte(mark)}
	_, err = io.Copy(f, s)
	f.flush()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case f.code < 0 && err != nil:
		return err
	case f.code < 0:
		return errors.New("comanda a fost întreruptă")
	case f.code > 0:
		return &ExitError{f.code}
	}
	return nil
}

// restartWait is how long Run waits for the service: an update of the panel
// restarts it, which takes a few seconds.
var restartWait = 30 * time.Second

// dialWait is Dial that waits while nobody listens on the socket.
func dialWait(ctx context.Context, socket string, req Request) (*Session, error) {
	end := time.Now().Add(restartWait)
	for {
		s, err := Dial(socket, req)
		// No permission: the socket is new and not given to the panel yet.
		down := errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrPermission)
		if !down || time.Now().After(end) {
			return s, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// runOutput passes whole lines on, without the terminal's carriage returns,
// and takes the exit code from the last one.
type runOutput struct {
	out  io.Writer
	mark []byte
	line []byte
	code int
	seen bool
}

func (o *runOutput) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			o.line = append(o.line, p...)
			if len(o.line) > maxFrame { // a program that never ends its line
				o.end()
			}
			break
		}
		o.line = append(o.line, p[:i+1]...)
		o.end()
		p = p[i+1:]
	}
	return n, nil
}

func (o *runOutput) end() {
	l := bytes.TrimRight(o.line, "\r\n")
	if c, ok := bytes.CutPrefix(l, o.mark); ok {
		if v, err := strconv.Atoi(string(c)); err == nil {
			o.code, o.seen = v, true
		}
	} else if len(o.line) > 0 {
		_, _ = o.out.Write(append(bytes.ReplaceAll(l, []byte("\r"), []byte("\n")), '\n'))
	}
	o.line = o.line[:0]
}

func (o *runOutput) flush() {
	if len(o.line) > 0 {
		o.end()
	}
	if !o.seen {
		o.code = -1
	}
}
