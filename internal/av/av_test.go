package av

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

// fakeClamd answers INSTREAM: FOUND when the stream holds "EICAR".
func fakeClamd(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				cmd, _ := r.ReadString(0)
				if cmd == "zPING\x00" {
					c.Write([]byte("PONG\x00"))
					return
				}
				var data bytes.Buffer
				for {
					var n uint32
					if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 {
						break
					}
					io.CopyN(&data, r, int64(n))
				}
				if strings.Contains(data.String(), "EICAR") {
					c.Write([]byte("stream: Eicar-Test-Signature FOUND\x00"))
				} else {
					c.Write([]byte("stream: OK\x00"))
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestScan(t *testing.T) {
	s := &Scanner{Addr: fakeClamd(t)}
	ctx := context.Background()
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Scan(ctx, "a.txt", strings.NewReader(strings.Repeat("x", 200000))); err != nil {
		t.Fatalf("clean: %v", err)
	}
	err := s.Scan(ctx, "v.com", strings.NewReader("X5O!P%@AP EICAR test"))
	var inf *Infected
	if !errors.As(err, &inf) || inf.Signature != "Eicar-Test-Signature" || !errors.Is(err, ErrInfected) {
		t.Fatalf("infected: %v", err)
	}
	if err := (&Scanner{}).Scan(ctx, "x", strings.NewReader("EICAR")); err != nil {
		t.Fatal("off scanner must pass")
	}
	if err := (&Scanner{Addr: "127.0.0.1:1"}).Scan(ctx, "x", strings.NewReader("a")); err == nil {
		t.Fatal("unreachable clamd must fail")
	}
}
