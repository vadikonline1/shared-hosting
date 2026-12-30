// Package health loads the page of a hosted domain the way a visitor would
// and finds where on the way it breaks: DNS, Cloudflare, the link between
// Cloudflare and this server, the web server or the site itself.
//
// Two loads are compared. The local one goes to this server's own web server
// on the loopback address. The public one goes where DNS sends visitors:
// through Cloudflare, or to this server's public address.
package health

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// States of a check, and of every step on the way.
const (
	OK      = "ok"
	Warn    = "warn" // works, or cannot be judged, but something needs a look
	Down    = "down"
	Unknown = "unknown" // the check itself could not be made
	Skip    = "skip"    // step not reached
)

// Causes: which part of the way is broken.
const (
	CauseServer    = "server"    // the web server does not answer locally
	CausePage      = "page"      // the site answers with an error
	CauseDNS       = "dns"       // no usable DNS record
	CauseElsewhere = "elsewhere" // DNS leads to another server
	CauseEdge      = "edge"      // this server cannot reach Cloudflare
	CauseLink      = "link"      // Cloudflare cannot reach this server
	CauseCF        = "cloudflare"
	CausePublic    = "public" // works on loopback, not on the public address
	CauseCert      = "cert"
	CauseBlocked   = "blocked" // Cloudflare refuses the automatic check
	CauseNoDNS     = "resolver"
)

// Hop is one step from the visitor to the page.
type Hop struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Result of one check.
type Result struct {
	State   string `json:"state"`
	Cause   string `json:"cause,omitempty"`
	Message string `json:"message"`          // one line, for people
	Advice  string `json:"advice,omitempty"` // what to do about it
	Hops    []Hop  `json:"hops,omitempty"`
	// Route is the network path to Cloudflare, looked up when the problem
	// is between the two.
	Route      []RouteHop `json:"route,omitempty"`
	LocalMS    int64      `json:"local_ms,omitempty"`
	PublicMS   int64      `json:"public_ms,omitempty"`
	Cloudflare bool       `json:"cloudflare,omitempty"`
	Ray        string     `json:"ray,omitempty"`
	// Cert is the certificate visitors get (nil = the page is not on HTTPS).
	Cert *Served `json:"cert,omitempty"`
}

// Served describes a certificate.
type Served struct {
	Hosts     []string  `json:"hosts,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

func served(c *x509.Certificate) *Served {
	s := &Served{Hosts: c.DNSNames, Issuer: c.Issuer.CommonName, NotBefore: c.NotBefore, NotAfter: c.NotAfter}
	if len(c.Issuer.Organization) > 0 {
		s.Issuer = c.Issuer.Organization[0]
	}
	return s
}

// Problem reports whether visitors are affected.
func (r Result) Problem() bool { return r.State == Down }

// Unset: the domain was simply never (or no longer) pointed at this server.
func (r Result) Unset() bool { return r.Cause == CauseDNS || r.Cause == CauseElsewhere }

// LinkTrouble: the trouble is between Cloudflare and this server.
func (r Result) LinkTrouble() bool { return r.Cause == CauseLink || r.Cause == CauseEdge }

// Target is a domain to check.
type Target struct {
	Host  string
	Path  string // "" = /
	HTTPS bool   // the site has a certificate
}

func (t Target) url(scheme string) string {
	p := t.Path
	if p == "" {
		p = "/"
	}
	return scheme + "://" + t.Host + p
}

// ValidPath checks the page to load: a path on the site, never a full URL.
func ValidPath(p string) error {
	bad := func(r rune) bool { return r <= ' ' || r == 0x7f || r == '\\' || r == '#' }
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || len(p) > 200 || strings.ContainsFunc(p, bad) {
		return errors.New("pagina verificată trebuie să fie o cale de pe site, ex. / sau /status")
	}
	if _, err := url.ParseRequestURI(p); err != nil {
		return errors.New("cale invalidă")
	}
	return nil
}

// Prober makes the checks. The zero value of each field is what a real
// server needs; tests replace them.
type Prober struct {
	// PublicIP is this server's address in DNS.
	PublicIP func() string
	// CFRanges are Cloudflare's networks.
	CFRanges func() []netip.Prefix
	// Lookup returns the addresses visitors get.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial connects; local tells which of the two loads asks.
	Dial func(ctx context.Context, addr string, local bool) (net.Conn, error)
	// Trace finds the path to an address.
	Trace func(ctx context.Context, ip netip.Addr) []RouteHop
	// Assigned reports whether an address is on one of this machine's interfaces.
	Assigned func(netip.Addr) bool
	Roots    *x509.CertPool

	LocalTimeout, PublicTimeout time.Duration
}

const (
	userAgent    = "hpanel-health/1.0"
	maxRedirects = 10
	maxBody      = 1 << 20
)

// load is the outcome of loading a page, redirects included.
type load struct {
	status    int
	empty     bool
	ms        int64
	err       error
	loop      bool
	leaves    string // redirected to this other host
	header    http.Header
	body      []byte // its beginning
	certErr   error  // why a browser would refuse the certificate
	connected bool
	cert      *Served // of the first host
}

func (l load) good() bool {
	return l.err == nil && !l.loop && !l.empty && (l.leaves != "" || l.status < 400 || l.status == http.StatusUnauthorized)
}

// stopped reports whether Cloudflare's own protection answered in place of
// the site. A 403 alone may also come from a wrong server behind it.
func (l load) stopped() bool {
	if l.header.Get("Cf-Mitigated") != "" {
		return true
	}
	return l.err == nil && (l.status == http.StatusForbidden || l.status == http.StatusTooManyRequests) &&
		(bytes.Contains(l.body, []byte("cf-error")) || bytes.HasPrefix(l.body, []byte("error code: 1")))
}

// fault says what is wrong with a page.
func (l load) fault() string {
	switch {
	case l.loop:
		return "redirecționări fără sfârșit"
	case l.err != nil:
		return errText(l.err)
	case l.empty:
		return "pagina e goală (răspuns 200 fără conținut)"
	}
	return "răspunde cu " + statusText(l.status)
}

func (l load) summary() string {
	if l.leaves != "" {
		return fmt.Sprintf("redirecționează spre %s, în %d ms", l.leaves, l.ms)
	}
	return fmt.Sprintf("%s, în %d ms", statusText(l.status), l.ms)
}

func statusText(code int) string {
	if t := http.StatusText(code); t != "" {
		return strconv.Itoa(code) + " " + t
	}
	return "codul " + strconv.Itoa(code)
}

func errText(err error) string {
	var ne net.Error
	var ce *tls.CertificateVerificationError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "conexiune refuzată"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "nu există rută până acolo"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "conexiunea a fost închisă fără răspuns"
	case errors.As(err, &ce):
		return "certificat refuzat: " + certText(ce.Err)
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "nu răspunde la timp"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}

func certText(err error) string {
	var inv x509.CertificateInvalidError
	var host x509.HostnameError
	var ua x509.UnknownAuthorityError
	switch {
	case errors.As(err, &inv) && inv.Reason == x509.Expired:
		return "expirat (" + inv.Cert.NotAfter.Format("2006-01-02") + ")"
	case errors.As(err, &host):
		return "nu acoperă acest domeniu"
	case errors.As(err, &ua):
		return "nu e emis de o autoritate recunoscută"
	}
	return err.Error()
}

var errAway = errors.New("alt server")

// fetch loads a page and follows its redirects like a browser. Before every
// request, dial says how to reach a host; errAway stops there: what another
// server answers is not this site's health.
func (p *Prober) fetch(ctx context.Context, rawURL string, timeout time.Duration, route func(u *url.URL) (func(ctx context.Context, port string) (net.Conn, error), error)) (l load) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	defer func() { l.ms = time.Since(start).Milliseconds() }()
	jar, _ := cookiejar.New(nil) // some sites set a cookie and redirect
	u, err := url.Parse(rawURL)
	if err != nil {
		return load{err: err}
	}
	host := u.Hostname()
	for range maxRedirects {
		dial, err := route(u)
		if errors.Is(err, errAway) {
			l.leaves = u.Scheme + "://" + u.Host
			return l
		}
		if err != nil {
			l.err = err
			return l
		}
		tr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				c, err := dial(ctx, port)
				l.connected = l.connected || err == nil
				return c, err
			},
			TLSClientConfig: &tls.Config{
				// Verified below: a bad certificate is reported, and the
				// page behind it still checked.
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if l.cert == nil && strings.EqualFold(u.Hostname(), host) && len(cs.PeerCertificates) > 0 {
						l.cert = served(cs.PeerCertificates[0])
					}
					if err := p.verify(cs, u.Hostname()); err != nil && l.certErr == nil {
						l.certErr = err
					}
					return nil
				},
			},
			MaxResponseHeaderBytes: 256 << 10,
		}
		c := &http.Client{Transport: tr, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			l.err = err
			return l
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "text/html,*/*;q=0.8")
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("X-HPanel-Nocache", "1") // the page itself, not a kept copy
		resp, err := c.Do(req)
		if err != nil {
			l.err = err
			return l
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		l.status, l.header, l.body = resp.StatusCode, resp.Header, body
		if err != nil {
			l.err = err // the page stops half way
			return l
		}
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			l.empty = resp.StatusCode == http.StatusOK && len(body) == 0
			return l
		}
		next, err := u.Parse(loc)
		if err != nil || next.Scheme != "http" && next.Scheme != "https" || next.Hostname() == "" {
			l.err = errors.New("redirecționare invalidă")
			return l
		}
		if port := next.Port(); port != "" && port != "80" && port != "443" {
			l.leaves = next.Host
			return l
		}
		u = next
	}
	l.loop = true
	return l
}

func (p *Prober) verify(cs tls.ConnectionState, host string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("fără certificat")
	}
	o := x509.VerifyOptions{DNSName: host, Roots: p.Roots, Intermediates: x509.NewCertPool()}
	for _, c := range cs.PeerCertificates[1:] {
		o.Intermediates.AddCert(c)
	}
	_, err := cs.PeerCertificates[0].Verify(o)
	return err
}

func (p *Prober) dial(ctx context.Context, addr string, local bool) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial(ctx, addr, local)
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "tcp", addr)
}

func (p *Prober) isCF(a netip.Addr) bool {
	return p.CFRanges != nil && slices.ContainsFunc(p.CFRanges(), func(n netip.Prefix) bool { return n.Contains(a) })
}

func (p *Prober) assigned(a netip.Addr) bool {
	if a.IsLoopback() || a.IsUnspecified() {
		return false
	}
	if p.Assigned != nil {
		return p.Assigned(a)
	}
	// Only an address of this machine can be bound (listing the interfaces
	// needs netlink, which the service may not use).
	c, err := net.ListenPacket("udp", netip.AddrPortFrom(a, 0).String())
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (p *Prober) isMe(a netip.Addr) bool {
	if p.PublicIP != nil {
		if me, err := netip.ParseAddr(p.PublicIP()); err == nil && me.Unmap() == a {
			return true
		}
	}
	return p.assigned(a)
}

func orDur(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (p *Prober) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	f := p.Lookup
	if f == nil {
		f = PublicLookup
	}
	l, err := f(ctx, host)
	if err != nil {
		return nil, err
	}
	// Visitors on IPv4 are never without an answer; prefer it.
	l = slices.Clone(l)
	for i := range l {
		l[i] = l[i].Unmap()
	}
	slices.SortStableFunc(l, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() })
	return l, nil
}

// where picks the address to load a host from: this server or Cloudflare.
// Any other address is never contacted: a client may put anything in DNS.
func (p *Prober) where(l []netip.Addr) (a netip.Addr, cf, ok bool) {
	for _, a := range l {
		if p.isCF(a) {
			return a, true, true
		}
		if p.isMe(a) {
			return a, false, true
		}
	}
	return netip.Addr{}, false, false
}

func (p *Prober) local(ctx context.Context, t Target) load {
	scheme := "http"
	if t.HTTPS {
		scheme = "https"
	}
	return p.fetch(ctx, t.url(scheme), orDur(p.LocalTimeout, 20*time.Second), func(u *url.URL) (func(context.Context, string) (net.Conn, error), error) {
		host := u.Hostname()
		if !t.HTTPS && u.Scheme == "https" {
			return nil, errAway // HTTPS is made by a proxy in front
		}
		if host != t.Host && host != "www."+t.Host && "www."+host != t.Host {
			return nil, errAway
		}
		return func(ctx context.Context, port string) (net.Conn, error) {
			return p.dial(ctx, net.JoinHostPort("127.0.0.1", port), true)
		}, nil
	})
}

func (p *Prober) public(ctx context.Context, t Target, scheme string, first netip.Addr) load {
	return p.fetch(ctx, t.url(scheme), orDur(p.PublicTimeout, 30*time.Second), func(u *url.URL) (func(context.Context, string) (net.Conn, error), error) {
		ip := first
		if host := u.Hostname(); host != t.Host {
			l, err := p.lookup(ctx, host)
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				return nil, fmt.Errorf("redirecționează spre %s, care nu are DNS", host)
			}
			var ok bool
			if ip, _, ok = p.where(l); !ok {
				return nil, errAway
			}
		}
		return func(ctx context.Context, port string) (net.Conn, error) {
			return p.dial(ctx, net.JoinHostPort(ip.String(), port), false)
		}, nil
	})
}

const (
	hopDNS    = "DNS"
	hopCF     = "Cloudflare"
	hopLink   = "Cloudflare → server"
	hopServer = "Server web"
	hopPage   = "Pagina"
)

// Check loads the page both ways and explains the difference.
func (p *Prober) Check(ctx context.Context, t Target) Result {
	loc := p.local(ctx, t)
	r := Result{State: OK, LocalMS: loc.ms}

	srv, page := Hop{hopServer, OK, "răspunde pe server"}, Hop{hopPage, OK, loc.summary()}
	if loc.err != nil && !loc.connected {
		srv = Hop{hopServer, Down, errText(loc.err)}
		page = Hop{hopPage, Skip, ""}
	} else if !loc.good() {
		page = Hop{hopPage, Down, loc.fault()}
	}

	addrs, lerr := p.lookup(ctx, t.Host)
	ip, cf, here := p.where(addrs)
	r.Cloudflare = cf
	dns := Hop{hopDNS, OK, ""}
	switch {
	case lerr != nil:
		dns.State, dns.Detail = Down, "fără înregistrare"
	case !here:
		dns.State, dns.Detail = Warn, "duce la "+joinAddrs(addrs)
	case cf:
		dns.Detail = "duce la Cloudflare (" + ip.String() + ")"
	default:
		dns.Detail = "duce la acest server (" + ip.String() + ")"
	}

	if !loc.good() {
		// Broken on the server: the way there does not matter yet.
		r.State = Down
		r.Hops = append(r.Hops, dns)
		if cf {
			r.Hops = append(r.Hops, Hop{hopCF, Skip, "neverificat: problema e pe server"})
		}
		r.Hops = append(r.Hops, srv, page)
		if srv.State == Down {
			r.Cause = CauseServer
			r.Message = "Serverul web nu răspunde pe acest server: " + errText(loc.err)
			r.Advice = "Verifică OpenLiteSpeed în Servicii și repornește-l de acolo."
			return r
		}
		r.Cause = CausePage
		r.Message = "Site-ul nu se încarcă nici pe server: " + loc.fault()
		r.Advice = pageAdvice(loc)
		return r
	}

	if lerr != nil {
		var de *net.DNSError
		if errors.As(lerr, &de) && !de.IsNotFound && !strings.Contains(de.Err, "misbehaving") {
			r.State, r.Cause = Unknown, CauseNoDNS
			r.Message = "Pe server site-ul merge, dar serverul nu a putut întreba niciun DNS"
			r.Advice = "Verifică ieșirea la Internet a serverului (portul 53)."
			dns.State, dns.Detail = Unknown, "niciun server DNS nu a răspuns"
		} else if de != nil && de.IsNotFound {
			r.State, r.Cause = Down, CauseDNS
			r.Message = "Pe server site-ul merge, dar domeniul nu are înregistrare DNS"
			r.Advice = "Adaugă un A spre " + p.publicIP() + " (site → DNS) și verifică dacă domeniul nu a expirat."
		} else {
			r.State, r.Cause = Down, CauseDNS
			r.Message = "Pe server site-ul merge, dar serverele de nume ale domeniului răspund cu eroare"
			r.Advice = "Verifică la registrar serverele de nume și DNSSEC."
			dns.Detail = "serverele de nume răspund cu eroare"
		}
		r.Hops = []Hop{dns, srv, page}
		return r
	}
	if !here {
		r.State, r.Cause = Down, CauseElsewhere
		r.Message = "Pe server site-ul merge, dar DNS-ul duce la alt server: " + joinAddrs(addrs)
		r.Advice = "Dacă site-ul trebuie servit de aici, pune în DNS un A spre " + p.publicIP() + "."
		r.Hops = []Hop{dns, srv, page}
		return r
	}
	if cf {
		p.viaCloudflare(ctx, t, ip, &r, dns, srv, page)
	} else {
		p.direct(ctx, t, ip, loc, &r, dns, srv, page)
	}
	return r
}

func (p *Prober) publicIP() string {
	if p.PublicIP != nil && p.PublicIP() != "" {
		return p.PublicIP()
	}
	return "IP-ul serverului"
}

func pageAdvice(l load) string {
	switch {
	case l.loop:
		return "Verifică regulile de redirecționare (.htaccess, setarea de adresă a aplicației)."
	case l.err == nil && l.status == http.StatusServiceUnavailable || l.status == http.StatusBadGateway || l.status == http.StatusGatewayTimeout:
		return "Aplicația din spate nu răspunde: verifică dacă rulează și logul ei (site → Loguri)."
	case l.err == nil && l.status >= 400 && l.status < 500:
		return "Verifică dacă pagina există. Dacă site-ul nu are pagină principală, alege aici altă cale de verificat."
	}
	return "Vezi logul de erori al site-ului (site → Loguri)."
}

func joinAddrs(l []netip.Addr) string {
	s := make([]string, 0, 3)
	for i, a := range l {
		if i == 3 {
			s = append(s, "…")
			break
		}
		s = append(s, a.String())
	}
	return strings.Join(s, ", ")
}

// direct checks a site without a proxy in front.
func (p *Prober) direct(ctx context.Context, t Target, ip netip.Addr, loc load, r *Result, dns, srv, page Hop) {
	scheme := "http"
	if t.HTTPS {
		scheme = "https"
	}
	pub := p.public(ctx, t, scheme, ip)
	r.PublicMS, r.Cert = pub.ms, pub.cert
	switch {
	case pub.err != nil && !pub.connected && !p.assigned(ip):
		// Behind NAT many routers do not lead back inside.
		srv.State, srv.Detail = Warn, "merge pe server; adresa publică nu se poate verifica din interior (NAT)"
		r.Message = "Merge pe server; adresa publică " + ip.String() + " nu se poate verifica din interiorul rețelei"
		if loc.certErr != nil && t.HTTPS {
			pub.certErr = loc.certErr
		}
	case pub.err != nil && !pub.connected:
		r.State, r.Cause = Down, CausePublic
		r.Message = fmt.Sprintf("Pe server site-ul merge, dar pe adresa publică %s: %s", ip, errText(pub.err))
		r.Advice = "Verifică firewall-ul și dacă OpenLiteSpeed ascultă pe toate adresele (porturile 80 și 443)."
		srv.State, srv.Detail = Down, ip.String()+": "+errText(pub.err)
	case !pub.good():
		r.State, r.Cause = Down, CausePublic
		r.Message = "Pe server site-ul merge, dar la adresa publică: " + pub.fault()
		r.Advice = pageAdvice(pub)
		page.State, page.Detail = Down, pub.fault()
	default:
		r.Message = "Se încarcă: " + pub.summary()
	}
	if r.State == OK && pub.certErr != nil {
		r.State, r.Cause = Down, CauseCert
		r.Message = "Pagina răspunde, dar browserele refuză certificatul SSL: " + certText(pub.certErr)
		r.Advice = "Emite din nou certificatul (site → SSL)."
		srv.State, srv.Detail = Down, "certificat "+certText(pub.certErr)
	}
	r.Hops = []Hop{dns, srv, page}
}

// Cloudflare's own errors about the server behind it
// (https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/).
var linkErrors = map[int][2]string{
	520: {"serverul a dat un răspuns gol sau de neînțeles", "Vezi logul de erori al site-ului; cauze dese: procesul moare în timpul cererii sau header-e prea mari."},
	521: {"serverul refuză conexiunea", "Ceva refuză Cloudflare pe portul 80 sau 443: verifică firewall-ul furnizorului sau al routerului și să fie permise rețelele Cloudflare (cloudflare.com/ips)."},
	522: {"conexiunea la server expiră", "Pachetele Cloudflare nu ajung la server: verifică firewall-ul furnizorului, redirecționarea porturilor 80 și 443 (NAT) și ca IP-ul din Cloudflare să fie al acestui server."},
	523: {"nu există rută până la server", "IP-ul din Cloudflare e greșit sau furnizorul are o problemă de rutare: compară IP-ul din Cloudflare cu cel al serverului și întreabă furnizorul."},
	524: {"serverul a acceptat conexiunea, dar nu a răspuns la timp", "Pagina e prea lentă pentru Cloudflare: verifică încărcarea serverului și logul site-ului."},
	525: {"negocierea TLS cu serverul eșuează", "Cloudflare cere HTTPS, dar site-ul nu are un certificat pe acest server: emite-l din site → SSL."},
	526: {"certificatul de pe server nu e valid", "Cloudflare e pe Full (strict) și refuză certificatul serverului: emite-l din nou din site → SSL."},
	530: {"Cloudflare nu găsește adresa serverului", "Verifică înregistrarea domeniului în Cloudflare: numele sau tunelul spre care duce nu există."},
}

// viaCloudflare checks a proxied site; the page is already known to work on
// the server itself.
func (p *Prober) viaCloudflare(ctx context.Context, t Target, ip netip.Addr, r *Result, dns, srv, page Hop) {
	pub := p.public(ctx, t, "https", ip)
	if pub.err != nil && pub.connected && !t.HTTPS && pub.header == nil {
		// No certificate at Cloudflare yet: visitors still have plain HTTP.
		if h := p.public(ctx, t, "http", ip); h.err == nil {
			pub = h
		}
	}
	r.PublicMS, r.Cert = pub.ms, pub.cert
	edge, link := Hop{hopCF, OK, "răspunde"}, Hop{hopLink, OK, ""}
	if pub.header != nil {
		r.Ray = pub.header.Get("Cf-Ray")
		if _, colo, ok := strings.Cut(r.Ray, "-"); ok {
			edge.Detail = "răspunde din " + colo
		}
	}
	const works = "Pe server site-ul merge, dar "
	switch {
	case pub.err != nil && !pub.connected:
		r.State, r.Cause = Down, CauseEdge
		r.Message = works + "serverul nu ajunge la Cloudflare: " + errText(pub.err)
		r.Advice = "Legătura dintre server și Cloudflare e întreruptă: verifică Internetul serverului și starea Cloudflare (cloudflarestatus.com)."
		edge.State, edge.Detail = Down, ip.String()+": "+errText(pub.err)
		link.State = Skip
	case pub.err != nil && pub.header == nil:
		r.State, r.Cause = Down, CauseCF
		r.Message = works + "Cloudflare nu dă un răspuns: " + errText(pub.err)
		r.Advice = "Verifică în Cloudflare certificatul de margine (SSL/TLS → Edge Certificates) și cloudflarestatus.com."
		edge.State, edge.Detail = Down, errText(pub.err)
		link.State = Skip
	case linkErrors[pub.status][0] != "" && pub.err == nil:
		e := linkErrors[pub.status]
		r.State, r.Cause = Down, CauseLink
		r.Message = fmt.Sprintf("%sprin Cloudflare nu: eroarea %d, %s", works, pub.status, e[0])
		r.Advice = e[1]
		link.State, link.Detail = Down, fmt.Sprintf("eroarea %d: %s", pub.status, e[0])
	case pub.loop:
		r.State, r.Cause = Down, CauseCF
		r.Message = works + "prin Cloudflare intră în redirecționări fără sfârșit"
		r.Advice = "În Cloudflare, SSL/TLS e probabil pe Flexible: pune-l pe Full (strict)."
		link.State, link.Detail = Down, "redirecționări fără sfârșit între HTTP și HTTPS"
	case pub.stopped():
		r.State, r.Cause = Warn, CauseBlocked
		r.Message = "Merge pe server; prin Cloudflare verificarea automată e oprită de protecția lui (" + strconv.Itoa(pub.status) + ")"
		r.Advice = "De obicei vizitatorii văd site-ul normal. Ca verificarea să treacă, permite în Cloudflare (Security → WAF → Tools) IP-ul " + p.publicIP() + "."
		edge.State, edge.Detail = Warn, "protecția Cloudflare oprește verificarea"
		link.State, link.Detail = Unknown, "nu se poate vedea"
	case !pub.good() && pub.err == nil && pub.status >= 500:
		r.State, r.Cause = Down, CauseLink
		r.Message = works + "prin Cloudflare " + pub.fault()
		r.Advice = "Verifică dacă IP-ul din Cloudflare e al acestui server, apoi încărcarea serverului și logul site-ului."
		link.State, link.Detail = Down, pub.fault()
	case !pub.good():
		r.State, r.Cause = Down, CauseCF
		r.Message = works + "prin Cloudflare: " + pub.fault()
		r.Advice = "Verifică în Cloudflare IP-ul spre care duce domeniul și regulile (Redirect Rules, Workers, cache), apoi dacă site-ul nu blochează el cererile venite prin Cloudflare."
		link.State, link.Detail = Down, pub.fault()
	case pub.certErr != nil:
		r.State, r.Cause = Down, CauseCert
		r.Message = "Pagina răspunde, dar browserele refuză certificatul Cloudflare: " + certText(pub.certErr)
		r.Advice = "Verifică SSL/TLS → Edge Certificates în Cloudflare (certificatul gratuit acoperă domeniul și un singur nivel de subdomenii)."
		edge.State, edge.Detail = Down, "certificat "+certText(pub.certErr)
	default:
		r.Message = "Se încarcă prin Cloudflare: " + pub.summary()
		link.Detail = "ajunge la server"
	}
	if r.LinkTrouble() {
		tr := p.Trace
		if tr == nil {
			tr = Trace
		}
		r.Route = tr(ctx, ip)
	}
	r.Hops = []Hop{dns, edge, link, srv, page}
}
