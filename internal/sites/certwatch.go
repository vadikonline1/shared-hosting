package sites

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/certscan"
	"github.com/vadikonline1/shared-hosting/internal/ssl"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// CertDays are the days before the end when the admin is told; 0 = expired.
var CertDays = []int{30, 15, 3, 2, 1, 0}

const day = 24 * time.Hour

// Where a watched certificate comes from.
const (
	CertPanel = "panel" // issued and renewed by the panel
	CertEdge  = "edge"  // what visitors get, when it is not the panel's
	CertFile  = "file"  // found in the sites' files
)

// WatchedCert is a certificate whose end is watched.
type WatchedCert struct {
	Key, Source string
	Name        string
	SiteID      int64 // 0 = no site
	Hosts       []string
	Issuer      string
	NotBefore   time.Time
	NotAfter    time.Time
	Paths       []string // CertFile
	Cloudflare  bool     // CertEdge: Cloudflare's own, which it renews
	Problem     string   // why the renewal fails
	// Replaced: a newer certificate for the same names exists; this one is
	// a left-over.
	Replaced bool
	Muted    bool
}

// Days left, rounded up: "3" during the last 72 hours; 0 = expired.
func (c WatchedCert) Days() int {
	return daysLeft(c.NotAfter, time.Now())
}

// daysLeft works in seconds: a Duration ends at 292 years, and "never" is
// written as the year 9999.
func daysLeft(end, now time.Time) int {
	const d = int64(day / time.Second)
	left := end.Unix() - now.Unix()
	if left <= 0 {
		return 0
	}
	return int((left + d - 1) / d)
}

// Expired reports whether the certificate is no longer valid.
func (c WatchedCert) Expired() bool { return !time.Now().Before(c.NotAfter) }

// level is the smallest of CertDays the certificate has come to (-1 = none).
//
// Automatic renewals wait until a third of the lifetime is left (30 days of
// 90), so a day count at or above that says nothing for them: with it every
// 45-day certificate would be announced each month. At the boundary the
// renewal gets one day to happen.
func (c WatchedCert) level(now time.Time) int {
	left, third := c.NotAfter.Sub(now), c.NotAfter.Sub(c.NotBefore)/3
	out := -1
	for _, d := range CertDays {
		limit := time.Duration(d) * day
		if limit > third+time.Hour {
			continue
		}
		if c.Cloudflare && d > 15 {
			continue // Cloudflare renews by itself in the last month
		}
		if limit > third-day {
			limit -= day
		}
		if left <= limit {
			out = d
		}
	}
	return out
}

func (c WatchedCert) covers(names []string) bool {
	i := ssl.Info{Hosts: c.Hosts}
	return len(names) > 0 && len(uncovered(&i, names)) == 0
}

// WatchedCerts lists every certificate known, the first to expire first.
func (m *Manager) WatchedCerts() ([]WatchedCert, error) {
	var out []WatchedCert
	for _, c := range m.Certs() {
		if c.Info != nil {
			out = append(out, WatchedCert{Key: "panel:" + c.Name, Source: CertPanel, Name: c.Name, SiteID: c.SiteID, Hosts: c.Info.Hosts,
				Issuer: c.Info.Issuer, NotBefore: c.Info.NotBefore, NotAfter: c.Info.NotAfter, Problem: c.State.Error})
		}
	}
	hosts, err := m.HealthHosts()
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		s := h.Result.Cert
		// An old check says nothing about what is served now.
		if s == nil || h.Off || time.Since(h.CheckedAt) > day {
			continue
		}
		if sameCert(out, s.NotBefore, s.NotAfter, []string{h.Host}) >= 0 {
			continue // the panel's, or one served for several domains
		}
		out = append(out, WatchedCert{Key: "edge:" + h.Host, Source: CertEdge, Name: h.Host, SiteID: h.SiteID, Hosts: s.Hosts,
			Issuer: s.Issuer, NotBefore: s.NotBefore, NotAfter: s.NotAfter, Cloudflare: h.Result.Cloudflare})
	}
	for _, f := range m.CertScan().Certs {
		if len(f.Paths) == 0 {
			continue
		}
		c := WatchedCert{Key: "file:" + f.Paths[0], Source: CertFile, Name: f.Name, Hosts: f.Hosts,
			Issuer: f.Issuer, NotBefore: f.NotBefore, NotAfter: f.NotAfter, Paths: f.Paths}
		if len(c.Hosts) == 0 {
			c.Hosts = []string{f.Name}
		}
		if f.SelfSigned {
			c.Issuer = "self-signed"
		}
		// A copy of one already listed, e.g. the file behind what visitors get.
		if i := sameCert(out, c.NotBefore, c.NotAfter, c.Hosts); i >= 0 {
			if out[i].Source == CertEdge {
				out[i].Paths = append(out[i].Paths, f.Paths...)
			}
			continue
		}
		out = append(out, c)
	}
	notices, err := m.Store.CertNotices()
	if err != nil {
		return nil, err
	}
	for i := range out {
		c := &out[i]
		c.Muted = notices[c.Key].Muted
		c.Replaced = c.Source == CertFile && slices.ContainsFunc(out, func(n WatchedCert) bool {
			return n.Source != CertEdge && n.NotAfter.After(c.NotAfter) && n.covers(c.Hosts)
		})
	}
	slices.SortStableFunc(out, func(a, b WatchedCert) int { return a.NotAfter.Compare(b.NotAfter) })
	return out, nil
}

// sameCert finds a certificate with the same dates and names (-1 = none).
func sameCert(l []WatchedCert, from, to time.Time, names []string) int {
	return slices.IndexFunc(l, func(c WatchedCert) bool {
		return c.NotAfter.Equal(to) && c.NotBefore.Equal(from) && c.covers(names)
	})
}

// CertScan is root's last report on the server's files.
func (m *Manager) CertScan() certscan.Report {
	if m.CertReport == "" {
		return certscan.Report{}
	}
	r, err := certscan.Load(m.CertReport)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("certificate din fișiere: %v", err)
	}
	return r
}

// CertScanOn reports whether the server's files can be searched.
func (m *Manager) CertScanOn() bool {
	if m.CertReport == "" || m.CertRequest == "" {
		return false
	}
	_, err := os.Stat(m.CertRequest) // made by the installer
	return err == nil
}

// RequestCertScan asks root for a new search.
func (m *Manager) RequestCertScan() error {
	if !m.CertScanOn() {
		return errors.New("căutarea în fișiere nu e instalată pe acest server")
	}
	return os.WriteFile(m.CertRequest, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o640)
}

// MuteCert turns the notifications about one certificate off or on.
func (m *Manager) MuteCert(key string, muted bool) error {
	list, err := m.WatchedCerts()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(list, func(c WatchedCert) bool { return c.Key == key }) {
		return store.ErrNotFound
	}
	return m.Store.MuteCert(key, muted)
}

// CertLoop checks once an hour until ctx ends.
func (m *Manager) CertLoop(ctx context.Context) {
	// The first health check and search after a boot come before.
	t := time.NewTimer(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := m.CheckCertDates(time.Now()); err != nil {
			log.Printf("expirarea certificatelor: %v", err)
		}
		t.Reset(time.Hour)
	}
}

// CheckCertDates tells the admin, in one message, about the certificates
// that came to one of CertDays since the last time.
func (m *Manager) CheckCertDates(now time.Time) error {
	list, err := m.WatchedCerts()
	if err != nil {
		return err
	}
	notices, err := m.Store.CertNotices()
	if err != nil {
		return err
	}
	var tell []WatchedCert
	for _, c := range list {
		n, known := notices[c.Key]
		delete(notices, c.Key)
		if !known || !n.NotAfter.Equal(c.NotAfter.Truncate(time.Second)) {
			n = store.CertNotice{Key: c.Key, Level: -1, Muted: n.Muted}
			known = false
		}
		l := c.level(now)
		if known && (l < 0 || n.Level >= 0 && n.Level <= l) {
			continue
		}
		n.NotAfter, n.Level = c.NotAfter, l
		if err := m.Store.SaveCertNotice(n); err != nil {
			return err
		}
		// A file that had already expired when it was found is a left-over.
		if l >= 0 && !c.Muted && !c.Replaced && !(l == 0 && !known && c.Source == CertFile) {
			tell = append(tell, c)
		}
	}
	for key, n := range notices {
		// One missing for a while (a failed search, checks turned off)
		// must not be announced again when it is back.
		if now.Sub(n.NotAfter) < 365*day {
			continue
		}
		if err := m.Store.DeleteCertNotice(key); err != nil {
			return err
		}
	}
	if s, b := certNotice(tell, now); s != "" && m.Notify != nil {
		m.Notify(s, b)
	}
	return nil
}

func expiresIn(days int) string {
	switch days {
	case 0:
		return "a expirat"
	case 1:
		return "expiră în cel mult o zi"
	}
	if days%100 >= 20 || days%100 == 0 {
		return fmt.Sprintf("expiră în %d de zile", days)
	}
	return fmt.Sprintf("expiră în %d zile", days)
}

// maxCertLines keeps a message readable (and under Telegram's limit).
const maxCertLines = 10

func certNotice(l []WatchedCert, now time.Time) (subject, body string) {
	if len(l) == 0 {
		return "", ""
	}
	left := func(c WatchedCert) int { return daysLeft(c.NotAfter, now) }
	slices.SortStableFunc(l, func(a, b WatchedCert) int { return cmp.Compare(left(a), left(b)) })
	mark := "⚠️"
	if left(l[0]) <= 3 {
		mark = "🔴"
	}
	if len(l) == 1 {
		subject = fmt.Sprintf("%s Certificatul SSL %s %s", mark, l[0].Name, expiresIn(left(l[0])))
	} else {
		subject = fmt.Sprintf("%s %d certificate SSL expiră curând; %s %s", mark, len(l), l[0].Name, expiresIn(left(l[0])))
	}
	var b strings.Builder
	for i, c := range l {
		if i == maxCertLines {
			fmt.Fprintf(&b, "…și încă %d\n\n", len(l)-i)
			break
		}
		fmt.Fprintf(&b, "%s: %s (%s)\n", c.Name, expiresIn(left(c)), c.NotAfter.Local().Format("2006-01-02 15:04"))
		if c.Issuer != "" {
			fmt.Fprintf(&b, "Emis de: %s\n", c.Issuer)
		}
		switch {
		case c.Source == CertPanel:
			b.WriteString("Panelul trebuia să-l fi reînnoit singur până acum.\n")
			if c.Problem != "" {
				fmt.Fprintf(&b, "Ultima încercare a eșuat: %s\n", c.Problem)
			}
			b.WriteString("Emite-l din panel → Setări → SSL.\n")
		case c.Cloudflare:
			b.WriteString("E certificatul arătat de Cloudflare, care de obicei îl reînnoiește singur. Verifică SSL/TLS → Edge Certificates în Cloudflare.\n")
		case c.Source == CertEdge:
			b.WriteString("E certificatul primit de vizitatori.\n")
			if len(c.Paths) > 0 {
				fmt.Fprintf(&b, "Fișier: %s\n", strings.Join(c.Paths[:min(3, len(c.Paths))], ", "))
			}
		default:
			fmt.Fprintf(&b, "Fișier: %s\nReînnoiește-l din programul care îl folosește.\n", strings.Join(c.Paths[:min(3, len(c.Paths))], ", "))
		}
		b.WriteByte('\n')
	}
	b.WriteString("Toate certificatele: panel → Health check")
	return subject, b.String()
}
