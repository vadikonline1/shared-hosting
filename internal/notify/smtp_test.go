package notify

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

// smtpSink accepts every mail and reports its recipient.
func smtpSink(t *testing.T) (string, chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := make(chan string, 20)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				w := func(s string) { c.Write([]byte(s + "\r\n")) }
				w("220 x")
				to, data := "", false
				for sc := bufio.NewScanner(c); sc.Scan(); {
					l := sc.Text()
					switch {
					case data:
						if l == "." {
							data = false
							out <- to
							w("250 ok")
						}
					case strings.HasPrefix(l, "RCPT TO:<"):
						to = strings.TrimSuffix(strings.TrimPrefix(l, "RCPT TO:<"), ">")
						w("250 ok")
					case l == "DATA":
						data = true
						w("354 go")
					case l == "QUIT":
						w("221 bye")
						return
					default:
						w("250 ok")
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), out
}
