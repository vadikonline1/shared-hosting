package health

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Resolvers visitors commonly use. They are asked first, because this
// server's own resolver may know the domain differently (local zones).
var publicResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// PublicLookup resolves a host the way the Internet sees it.
func PublicLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookupVia(ctx, host, publicResolvers)
}

func lookupVia(ctx context.Context, host string, servers []string) ([]netip.Addr, error) {
	name := strings.TrimSuffix(host, ".") + "." // no search domains
	var failed error
	ask := func(r *net.Resolver) ([]netip.Addr, error, bool) {
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		l, err := r.LookupNetIP(c, "ip", name)
		if err == nil {
			return l, nil, true
		}
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return nil, err, true
		}
		// An answer with an error says more than no answer.
		if failed == nil || strings.Contains(err.Error(), "misbehaving") {
			failed = err
		}
		return nil, nil, false
	}
	for _, s := range servers {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, s)
		}}
		if l, err, ok := ask(r); ok {
			return l, err
		}
	}
	if l, err, ok := ask(net.DefaultResolver); ok {
		return l, err
	}
	return nil, failed
}
