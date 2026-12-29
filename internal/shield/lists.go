package shield

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ListDef is a public list of addresses known for attacks.
type ListDef struct {
	Key, Name, Desc, Site string
	URLs                  []string
	Every                 time.Duration
	On                    bool
}

// Lists is the catalogue. The ones on by default hold only networks run by
// criminals or addresses seen attacking many servers; the others may also
// catch shared or recycled addresses.
var Lists = []ListDef{
	{Key: "spamhaus", Name: "Spamhaus DROP", Desc: "rețele deținute de infractori (spam, malware, botnet)", Site: "https://www.spamhaus.org/drop/", On: true, Every: 24 * time.Hour,
		URLs: []string{"https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"}},
	{Key: "cins", Name: "CINS Army", Desc: "IP-uri cu reputație foarte proastă, văzute atacând", Site: "https://cinsscore.com/", On: true, Every: 12 * time.Hour,
		URLs: []string{"https://cinsscore.com/list/ci-badguys.txt"}},
	{Key: "et", Name: "Emerging Threats", Desc: "servere compromise care atacă altele", Site: "https://rules.emergingthreats.net/", On: true, Every: 12 * time.Hour,
		URLs: []string{"https://rules.emergingthreats.net/blockrules/compromised-ips.txt"}},
	{Key: "blocklistde", Name: "blocklist.de", Desc: "atacuri raportate în ultimele 48 de ore (SSH, mail, web); mai agresivă", Site: "https://www.blocklist.de/", Every: 6 * time.Hour,
		URLs: []string{"https://lists.blocklist.de/lists/all.txt"}},
	{Key: "firehol1", Name: "FireHOL Level 1", Desc: "agregat din mai multe liste cu puține greșeli", Site: "https://iplists.firehol.org/", Every: 12 * time.Hour,
		URLs: []string{"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"}},
	{Key: "tor", Name: "Ieșiri Tor", Desc: "blochează vizitatorii prin rețeaua Tor", Site: "https://check.torproject.org/", Every: 6 * time.Hour,
		URLs: []string{"https://check.torproject.org/torbulkexitlist"}},
}

const (
	maxCustomLists = 5
	maxListBytes   = 16 << 20
	maxListEntries = 200000
)

// Cloudflare's own ranges (https://www.cloudflare.com/ips/), refreshed
// daily. They carry the visitors of proxied sites and must never be blocked.
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

// reserved ranges are never taken from a public list (some list them as
// "bogons", which would cut off private networks).
var reserved = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.168.0.0/16", "224.0.0.0/3", "::/8", "fc00::/7", "fe80::/10", "ff00::/8")

func mustPrefixes(l ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(l))
	for i, s := range l {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func overlapsAny(p netip.Prefix, l []netip.Prefix) bool {
	for _, q := range l {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

// ParseList reads one address or CIDR per line ('#' and ';' start
// comments), or Spamhaus's JSON lines. Unusable lines are skipped.
func ParseList(r io.Reader) []netip.Prefix {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() && len(out) < maxListEntries {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "{") {
			var j struct {
				CIDR string `json:"cidr"`
			}
			if json.Unmarshal([]byte(l), &j) != nil {
				continue
			}
			l = j.CIDR
		}
		if i := strings.IndexAny(l, "#; \t,"); i >= 0 {
			l = l[:i]
		}
		if l == "" {
			continue
		}
		p, err := ParsePrefix(l)
		if err != nil || overlapsAny(p, reserved) {
			continue
		}
		// A list that blocks a large part of the Internet is broken.
		if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ParsePrefix accepts an address or a CIDR and returns the masked prefix.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("adresă IP sau rețea invalidă: folosește 1.2.3.4, 1.2.3.0/24 sau 2001:db8::/48")
	}
	return p.Masked(), nil
}

// Merge sorts prefixes and drops those contained in others.
func Merge(l []netip.Prefix) []netip.Prefix {
	l = slices.Clone(l)
	slices.SortFunc(l, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := l[:0]
	for _, p := range l {
		if n := len(out); n > 0 && out[n-1].Contains(p.Addr()) && out[n-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ListStatus is what the panel shows about a list.
type ListStatus struct {
	Key     string    `json:"key"`
	Updated time.Time `json:"updated"`
	Tried   time.Time `json:"tried"`
	Entries int       `json:"entries"`
	Error   string    `json:"error,omitempty"`
}

// listStore downloads lists into Dir and combines them for the kernel.
type listStore struct {
	Dir  string
	HTTP *http.Client
}

func customKey(u string) string {
	h := sha256.Sum256([]byte(u))
	return "custom-" + hex.EncodeToString(h[:6])
}

func (ls *listStore) status() map[string]ListStatus {
	out := map[string]ListStatus{}
	b, err := os.ReadFile(filepath.Join(ls.Dir, "status.json"))
	if err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func (ls *listStore) fetch(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "hpanel")
	resp, err := ls.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("răspuns %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err == nil && len(b) > maxListBytes {
		err = errors.New("lista e prea mare")
	}
	return b, err
}

// refresh downloads the enabled lists that are due (all of them when
// force). A failed or empty download keeps the previous copy.
func (ls *listStore) refresh(ctx context.Context, s Settings, now time.Time, force bool) {
	st := ls.status()
	type job struct {
		key   string
		urls  []string
		every time.Duration
	}
	jobs := []job{{"cloudflare", []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"}, 24 * time.Hour}}
	for _, l := range Lists {
		if s.Lists[l.Key] {
			jobs = append(jobs, job{l.Key, l.URLs, l.Every})
		}
	}
	for _, u := range s.Custom {
		jobs = append(jobs, job{customKey(u), []string{u}, 12 * time.Hour})
	}
	changed := false
	for _, j := range jobs {
		cur := st[j.key]
		wait := j.every
		if cur.Error != "" {
			wait = time.Hour
		}
		if !force && now.Sub(cur.Tried) < wait {
			continue
		}
		cur.Key, cur.Tried, changed = j.key, now, true
		var all []netip.Prefix
		var err error
		for _, u := range j.urls {
			var b []byte
			if b, err = ls.fetch(ctx, u); err != nil {
				break
			}
			got := ParseList(bytes.NewReader(append(b, '\n')))
			if len(got) == 0 {
				err = errors.New("lista primită e goală sau are alt format")
				break
			}
			all = append(all, got...)
		}
		if err == nil {
			var buf bytes.Buffer
			for _, p := range Merge(all) {
				fmt.Fprintln(&buf, p)
			}
			err = writeAtomic(filepath.Join(ls.Dir, j.key+".txt"), buf.Bytes())
			cur.Updated, cur.Entries, cur.Error = now, len(all), ""
		}
		if err != nil {
			cur.Error = clip(err.Error())
		}
		st[j.key] = cur
	}
	if changed {
		b, _ := json.Marshal(st)
		_ = writeAtomic(filepath.Join(ls.Dir, "status.json"), b)
	}
}

func (ls *listStore) load(key string) []netip.Prefix {
	f, err := os.Open(filepath.Join(ls.Dir, key+".txt"))
	if err != nil {
		return nil
	}
	defer f.Close()
	return ParseList(f)
}

// combined is the union of the enabled lists.
func (ls *listStore) combined(s Settings) []netip.Prefix {
	var all []netip.Prefix
	for _, l := range Lists {
		if s.Lists[l.Key] {
			all = append(all, ls.load(l.Key)...)
		}
	}
	for _, u := range s.Custom {
		all = append(all, ls.load(customKey(u))...)
	}
	return Merge(all)
}

// cloudflare returns the current Cloudflare ranges: always the built-in
// ones, plus those downloaded.
func (ls *listStore) cloudflare() []netip.Prefix {
	l := mustPrefixes(cloudflareRanges...)
	return Merge(append(l, ls.load("cloudflare")...))
}

// Cloudflare returns Cloudflare's current networks.
func Cloudflare(p Paths) []netip.Prefix {
	return (&listStore{Dir: p.ListsDir}).cloudflare()
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".shield-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
