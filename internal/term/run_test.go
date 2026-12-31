package term

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeDaemon runs the scripts here, without a user or namespaces.
func fakeDaemon(t *testing.T) string {
	sock := filepath.Join(t.TempDir(), "t.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				var r Request
				_ = json.Unmarshal([]byte(line), &r)
				c.Write([]byte("ok\n"))
				out, _ := exec.Command("bash", "--norc", "-c", r.Script).CombinedOutput()
				c.Write(bytes.ReplaceAll(out, []byte("\n"), []byte("\r\n"))) // as a terminal does
			}()
		}
	}()
	return sock
}

func TestRun(t *testing.T) {
	sock := fakeDaemon(t)
	run := func(script string) (string, error) {
		var b bytes.Buffer
		err := Run(context.Background(), sock, Request{Domain: "a.ro", Slug: "a_ro", Script: script}, &b)
		return b.String(), err
	}
	if out, err := run("echo unu; echo doi >&2; printf trei"); err != nil || strings.TrimSpace(out) != "unu\ndoi\ntrei" {
		t.Errorf("%q %v", out, err)
	}
	var x *ExitError
	if out, err := run("echo rau\nexit 7"); !errors.As(err, &x) || x.Code != 7 || !strings.Contains(out, "rau") {
		t.Errorf("%q %v", out, err)
	}
	if out, err := run("read x; echo \"$? fără intrare\""); err != nil || !strings.Contains(out, "1 fără intrare") {
		t.Errorf("%q %v", out, err)
	}
	// Killed before its end: not a success.
	if _, err := run("echo x; kill -9 $$"); err == nil || errors.As(err, &x) {
		t.Errorf("killed: %v", err)
	}
	for _, s := range []string{"", strings.Repeat("x", maxScript+1), "a\x00b"} {
		if _, err := run(s); err == nil {
			t.Errorf("accepted %.10q", s)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := Run(ctx, sock, Request{Domain: "a.ro", Slug: "a_ro", Script: "sleep 2"}, &bytes.Buffer{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timeout: %v", err)
	}
}

// An update restarts the service while a job of several commands runs.
func TestRunWaitsForService(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	req := Request{Domain: "a.ro", Slug: "a_ro", Script: "true"}
	go func() {
		time.Sleep(500 * time.Millisecond)
		ln, err := net.Listen("unix", sock)
		if err != nil {
			return
		}
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		bufio.NewReader(c).ReadString('\n')
		io.WriteString(c, "utilizator lipsă\n")
	}()
	if err := Run(context.Background(), sock, req, io.Discard); err == nil || err.Error() != "utilizator lipsă" {
		t.Errorf("did not wait for the service: %v", err)
	}
	old := restartWait
	restartWait = 0
	defer func() { restartWait = old }()
	if err := Run(context.Background(), sock+"x", req, io.Discard); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no service: %v", err)
	}
}
