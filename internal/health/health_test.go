package health

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var (
	me    = netip.MustParseAddr("203.0.113.7")
	edge  = netip.MustParseAddr("104.16.1.1")
	other = netip.MustParseAddr("198.51.100.9")
)

// world is this server (OpenLiteSpeed) and what answers on its public
// address or at Cloudflare. A nil handler refuses connections.
type world struct {
	local, public http.HandlerFunc
	dns           map[string]netip.Addr
	dnsErr        error
	strangers     atomic.Int32 // connections anywhere else
	mine          bool         // the public address is on an interface
	traced        atomic.Int32
}

func (w *world) prober(t *testing.T) *Prober {
	pool := x509.NewCertPool()
	start := func(h func() http.HandlerFunc) (plain, secure string) {
		hf := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { h()(rw, r) })
		a, b := httptest.NewServer(hf), httptest.NewTLSServer(hf) // certificate for example.com
		pool.AddCert(b.Certificate())
		t.Cleanup(a.Close)
		t.Cleanup(b.Close)
		return a.Listener.Addr().String(), b.Listener.Addr().String()
	}
	l80, l443 := start(func() http.HandlerFunc { return w.local })
	p80, p443 := start(func() http.HandlerFunc { return w.public })
	return &Prober{
		PublicIP: me.String, Roots: pool, LocalTimeout: 2 * time.Second, PublicTimeout: 2 * time.Second,
		CFRanges: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("104.16.0.0/13")} },
		Assigned: func(a netip.Addr) bool { return w.mine && a == me },
		Trace: func(context.Context, netip.Addr) []RouteHop {
			w.traced.Add(1)
			return []RouteHop{{TTL: 1, Addr: "10.0.0.1", MS: 1}}
		},
		Lookup: func(_ context.Context, h string) ([]netip.Addr, error) {
			if w.dnsErr != nil {
				return nil, w.dnsErr
			}
			if a, ok := w.dns[h]; ok {
				return []netip.Addr{a}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
		},
		Dial: func(ctx context.Context, addr string, local bool) (net.Conn, error) {
			ip, port, _ := net.SplitHostPort(addr)
			h, to := w.public, map[string]string{"80": p80, "443": p443}[port]
			switch {
			case local && ip == "127.0.0.1":
				h, to = w.local, map[string]string{"80": l80, "443": l443}[port]
			case ip != me.String() && ip != edge.String():
				w.strangers.Add(1)
			}
			if h == nil {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			}
			return new(net.Dialer).DialContext(ctx, "tcp", to)
		},
	}
}

func say(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cf-Ray", "8abc-OTP")
		w.WriteHeader(code)
		w.Write([]byte(body))
	}
}

func hop(r Result, name string) string {
	for _, h := range r.Hops {
		if h.Name == name {
			return h.State
		}
	}
	return "-"
}

func TestCheck(t *testing.T) {
	good := say(200, "salut")
	to := func(u string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, u, http.StatusFound) }
	}
	atCF := map[string]netip.Addr{"example.com": edge}
	atMe := map[string]netip.Addr{"example.com": me}
	mitigated := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(403)
	}
	cookie := func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("seen"); err != nil {
			http.SetCookie(w, &http.Cookie{Name: "seen", Value: "1", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		w.Write([]byte("salut"))
	}
	hang := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	cases := []struct {
		name         string
		w            world
		http         bool // the site has no certificate
		state, cause string
		say          string
		link         string // state of "Cloudflare → server"
		traced       bool
	}{
		{name: "up through cloudflare", w: world{local: good, public: good, dns: atCF}, state: OK, link: OK, say: "prin Cloudflare: 200"},
		{name: "up directly", w: world{local: good, public: good, dns: atMe}, state: OK, link: "-", say: "200 OK"},
		{name: "cookie then redirect", w: world{local: cookie, public: cookie, dns: atMe}, state: OK, link: "-"},
		{name: "login needed", w: world{local: say(401, "x"), public: say(401, "x"), dns: atCF}, state: OK, link: OK},
		{name: "refused by server", w: world{local: good, public: say(521, "x"), dns: atCF}, state: Down, cause: CauseLink, link: Down, say: "521", traced: true},
		{name: "timeout to server", w: world{local: good, public: say(522, "x"), dns: atCF}, state: Down, cause: CauseLink, link: Down, say: "522", traced: true},
		{name: "strict certificate", w: world{local: good, public: say(526, "x"), dns: atCF}, state: Down, cause: CauseLink, link: Down, say: "certificatul", traced: true},
		{name: "bad gateway", w: world{local: good, public: say(502, "x"), dns: atCF}, state: Down, cause: CauseLink, link: Down, traced: true},
		{name: "cloudflare out of reach", w: world{local: good, dns: atCF}, state: Down, cause: CauseEdge, link: Skip, say: "nu ajunge la Cloudflare", traced: true},
		{name: "cloudflare silent", w: world{local: good, public: hang, dns: atCF}, state: Down, cause: CauseCF, link: Skip, say: "la timp"},
		{name: "flexible loop", w: world{local: good, public: to("https://example.com/"), dns: atCF}, state: Down, cause: CauseCF, link: Down, say: "fără sfârșit"},
		{name: "challenge", w: world{local: good, public: mitigated, dns: atCF}, state: Warn, cause: CauseBlocked, link: Unknown},
		{name: "firewall rule", w: world{local: good, public: say(403, "error code: 1020"), dns: atCF}, state: Warn, cause: CauseBlocked, link: Unknown},
		{name: "another server refuses", w: world{local: good, public: say(403, "Forbidden"), dns: atCF}, state: Down, cause: CauseCF, link: Down, say: "403"},
		{name: "site broken", w: world{local: say(500, "x"), public: good, dns: atCF}, state: Down, cause: CausePage, link: "-", say: "500"},
		{name: "white page", w: world{local: say(200, ""), public: good, dns: atMe}, state: Down, cause: CausePage, link: "-", say: "goală"},
		{name: "missing page", w: world{local: say(404, "x"), public: good, dns: atMe}, state: Down, cause: CausePage, link: "-", say: "404"},
		{name: "slow site", w: world{local: hang, public: good, dns: atMe}, state: Down, cause: CausePage, link: "-", say: "la timp"},
		{name: "web server stopped", w: world{public: good, dns: atMe}, state: Down, cause: CauseServer, link: "-", say: "refuzată"},
		{name: "no dns", w: world{local: good}, state: Down, cause: CauseDNS, link: "-"},
		{name: "broken name servers", w: world{local: good, dnsErr: &net.DNSError{Err: "server misbehaving"}}, state: Down, cause: CauseDNS, link: "-"},
		{name: "no resolver", w: world{local: good, dnsErr: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}, state: Unknown, cause: CauseNoDNS, link: "-"},
		{name: "other server", w: world{local: good, public: good, dns: map[string]netip.Addr{"example.com": other}}, state: Down, cause: CauseElsewhere, link: "-", say: "198.51.100.9"},
		{name: "behind nat", w: world{local: good, dns: atMe}, state: OK, link: "-", say: "interiorul"},
		{name: "own address refuses", w: world{local: good, dns: atMe, mine: true}, state: Down, cause: CausePublic, link: "-"},
		{name: "redirect to elsewhere", w: world{local: to("https://alt.ro/x"), public: to("https://alt.ro/x"), dns: map[string]netip.Addr{"example.com": me, "alt.ro": other}}, state: OK, link: "-", say: "alt.ro"},
		{name: "redirect to nowhere", w: world{local: to("https://alt.ro/x"), public: to("https://alt.ro/x"), dns: atMe}, state: Down, cause: CausePublic, link: "-", say: "alt.ro, care nu are DNS"},
		{name: "app forces https behind flexible", w: world{local: to("https://example.com/"), public: good, dns: atCF}, http: true, state: OK, link: OK},
	}
	for i := range cases {
		c := &cases[i]
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := c.w.prober(t).Check(context.Background(), Target{Host: "example.com", HTTPS: !c.http})
			if r.State != c.state || r.Cause != c.cause || !strings.Contains(r.Message, c.say) || hop(r, hopLink) != c.link {
				t.Fatalf("got %+v", r)
			}
			if (len(r.Route) > 0) != c.traced {
				t.Fatalf("route = %v", r.Route)
			}
			if c.w.strangers.Load() != 0 {
				t.Fatal("contacted an address that is neither this server nor Cloudflare")
			}
			if r.State != OK && r.Advice == "" {
				t.Fatal("no advice")
			}
		})
	}
}

// The page loads, but the certificate is for another name.
func TestCertificate(t *testing.T) {
	good := say(200, "salut")
	w := world{local: good, public: good, dns: map[string]netip.Addr{"alt.ro": me}}
	r := w.prober(t).Check(context.Background(), Target{Host: "alt.ro", HTTPS: true})
	if r.State != Down || r.Cause != CauseCert || !strings.Contains(r.Message, "nu acoperă") {
		t.Fatalf("got %+v", r)
	}
}

// Cloudflare's edge has no certificate yet; plain HTTP still works.
func TestNoEdgeCertificate(t *testing.T) {
	good := say(200, "salut")
	w := world{local: good, public: good, dns: map[string]netip.Addr{"example.com": edge}}
	p := w.prober(t)
	dial := p.Dial
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, net.ErrClosed }})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	p.Dial = func(ctx context.Context, addr string, local bool) (net.Conn, error) {
		if !local && strings.HasSuffix(addr, ":443") {
			return new(net.Dialer).DialContext(ctx, "tcp", ln.Addr().String())
		}
		return dial(ctx, addr, local)
	}
	if r := p.Check(context.Background(), Target{Host: "example.com"}); r.State != OK || r.Cert != nil {
		t.Fatalf("http only site: %+v", r)
	}
	if r := p.Check(context.Background(), Target{Host: "example.com", HTTPS: true}); r.Cause != CauseCF {
		t.Fatalf("https site: %+v", r)
	}
}

func TestValidPath(t *testing.T) {
	for _, p := range []string{"/", "/status", "/a/b.php?x=1&y=2"} {
		if err := ValidPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"", "status", "//evil.ro/", "/a b", "/a\r\nHost: x", "/#x", "/%zz", "/" + strings.Repeat("a", 200)} {
		if ValidPath(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestAssigned(t *testing.T) {
	p := &Prober{}
	for _, a := range []string{"203.0.113.250", "127.0.0.1", "0.0.0.0", "2001:db8::1"} {
		if p.assigned(netip.MustParseAddr(a)) {
			t.Errorf("%s is not this machine's", a)
		}
	}
}

// The certificate visitors get is reported.
func TestCheckServedCertificate(t *testing.T) {
	good := say(200, "salut")
	w := world{local: good, public: good, dns: map[string]netip.Addr{"example.com": me}}
	r := w.prober(t).Check(context.Background(), Target{Host: "example.com", HTTPS: true})
	if r.State != OK || r.Cert == nil || r.Cert.NotAfter.IsZero() || len(r.Cert.Hosts) == 0 {
		t.Fatalf("%+v", r)
	}
}
