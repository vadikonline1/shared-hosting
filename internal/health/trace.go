package health

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// RouteHop is one router on the network path.
type RouteHop struct {
	TTL  int     `json:"ttl"`
	Addr string  `json:"addr,omitempty"` // "" = no answer
	MS   float64 `json:"ms,omitempty"`
}

const traceHops, traceGroup = 20, 4

// Trace finds the routers between this server and an IPv4 address, without
// privileges: like tracepath, it sends UDP packets that live 1, 2, 3…
// routers long and reads from the socket's error queue who dropped them.
// Routers that do not answer have no address; silent ones at the end are
// left out, and the target itself is there only if it answered.
func Trace(ctx context.Context, ip netip.Addr) []RouteHop {
	if !ip.Is4() {
		return nil
	}
	var hops []RouteHop
	last, end := 0, false
	// A few at a time: the target limits its answers too, and would seem
	// farther than it is. Two silent groups in a row: nothing more to learn.
	for len(hops) < traceHops && len(hops)-last < 2*traceGroup && !end && ctx.Err() == nil {
		group := make([]RouteHop, traceGroup)
		var wg sync.WaitGroup
		for i := range group {
			ttl := len(hops) + i + 1
			wg.Go(func() {
				group[i].TTL = ttl
				for range 2 { // routers limit how often they answer
					if a, d, ok := probeTTL(ip, ttl, time.Second); ok {
						group[i].Addr, group[i].MS = a.String(), float64(d.Microseconds()/10)/100
						return
					}
				}
			})
		}
		wg.Wait()
		for _, h := range group {
			hops = append(hops, h)
			if h.Addr != "" {
				last = len(hops)
			}
			if h.Addr == ip.String() {
				end = true
				break
			}
		}
	}
	return hops[:last]
}

func probeTTL(ip netip.Addr, ttl int, wait time.Duration) (from netip.Addr, took time.Duration, ok bool) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	if unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1) != nil || unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl) != nil {
		return
	}
	start := time.Now()
	if unix.Sendto(fd, make([]byte, 24), 0, &unix.SockaddrInet4{Port: 33433 + ttl, Addr: ip.As4()}) != nil {
		return
	}
	for {
		left := wait - time.Since(start)
		if left <= 0 {
			return
		}
		// POLLERR is always reported; nothing else is waited for.
		if _, err := unix.Poll([]unix.PollFd{{Fd: int32(fd)}}, int(left.Milliseconds())+1); err != nil && err != unix.EINTR {
			return
		}
		oob := make([]byte, 512)
		_, n, _, _, err := unix.Recvmsg(fd, make([]byte, 64), oob, unix.MSG_ERRQUEUE)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			return
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:n])
		if err != nil {
			return
		}
		for _, m := range msgs {
			if m.Header.Level != unix.IPPROTO_IP || m.Header.Type != unix.IP_RECVERR {
				continue
			}
			// struct sock_extended_err (16 bytes: errno, origin at byte 4),
			// then the sockaddr_in of who sent it (address at byte 4).
			const origin, offender = 4, 16
			if len(m.Data) < offender+8 || m.Data[origin] != unix.SO_EE_ORIGIN_ICMP || binary.NativeEndian.Uint16(m.Data[offender:]) != unix.AF_INET {
				continue
			}
			return netip.AddrFrom4([4]byte(m.Data[offender+4 : offender+8])), time.Since(start), true
		}
	}
}
