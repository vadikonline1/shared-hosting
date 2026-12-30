package vulnscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Sources are the databases' addresses (replaced in tests). Only names and
// versions of software are sent there, never the site's domain.
type Sources struct {
	OSV    string // package vulnerabilities, Drupal and others
	WPVuln string // WordPress, plugins, themes
	WPOrg  string // the current WordPress release
	KEV    string // what attackers use (CISA)
	EOL    string // supported versions of PHP, Node.js, Python
	Client *http.Client
}

// DefaultSources are free and need no account.
func DefaultSources() Sources {
	return Sources{
		OSV: "https://api.osv.dev", WPVuln: "https://www.wpvulnerability.net", WPOrg: "https://api.wordpress.org",
		KEV: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EOL: "https://endoflife.date",
	}
}

// Session looks components up; it asks once for what several sites share.
type Session struct {
	src   Sources
	sem   chan struct{}
	kev   func() (map[string]bool, error)
	mu    sync.Mutex
	cache map[string]*fetched
	now   time.Time
}

type fetched struct {
	once sync.Once
	body []byte
	err  error
}

// NewSession starts one round of checks.
func NewSession(ctx context.Context, src Sources) *Session {
	if src.Client == nil {
		src.Client = &http.Client{Timeout: 60 * time.Second}
	}
	s := &Session{src: src, sem: make(chan struct{}, 6), cache: map[string]*fetched{}, now: time.Now()}
	s.kev = sync.OnceValues(func() (map[string]bool, error) {
		var f struct {
			Vulnerabilities []struct{ CveID string }
		}
		if err := s.get(ctx, src.KEV, &f); err != nil {
			return nil, err
		}
		if len(f.Vulnerabilities) == 0 {
			return nil, errors.New("listă goală")
		}
		m := map[string]bool{}
		for _, v := range f.Vulnerabilities {
			m[v.CveID] = true
		}
		return m, nil
	})
	return s
}

const maxBody = 64 << 20

func (s *Session) do(ctx context.Context, method, u string, body []byte) ([]byte, error) {
	s.sem <- struct{}{}
	defer func() { <-s.sem }()
	var err error
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(try*try) * 2 * time.Second):
			}
		}
		var req *http.Request
		if req, err = http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body)); err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "hpanel")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		var resp *http.Response
		if resp, err = s.src.Client.Do(req); err != nil {
			continue
		}
		var b []byte
		b, err = io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			return b, nil
		}
		err = fmt.Errorf("%s: %s", req.URL.Host, resp.Status)
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			return nil, err
		}
	}
	return nil, err
}

func (s *Session) get(ctx context.Context, u string, v any) error {
	s.mu.Lock()
	f := s.cache[u]
	if f == nil {
		f = &fetched{}
		s.cache[u] = f
	}
	s.mu.Unlock()
	f.once.Do(func() { f.body, f.err = s.do(ctx, "GET", u, nil) })
	if f.err != nil {
		return f.err
	}
	return json.Unmarshal(f.body, v)
}

// Check looks all the components of a site up. The second result lists the
// components (by Key) that could not be checked.
func (s *Session) Check(ctx context.Context, comps []Component) (Report, map[string]bool) {
	r := Report{Components: len(comps)}
	unchecked := map[string]bool{}
	found := make([]Finding, len(comps))
	errs := make([]error, len(comps))
	var pkgs []int
	var wg sync.WaitGroup
	for i, c := range comps {
		found[i].Component = c
		switch c.Eco {
		case EcoWP, EcoPlugin, EcoTheme:
			wg.Go(func() { errs[i] = s.wordpress(ctx, &found[i]) })
		case EcoRuntime:
			wg.Go(func() { errs[i] = s.runtime(ctx, &found[i]) })
		default:
			pkgs = append(pkgs, i)
		}
	}
	wg.Go(func() {
		if err := s.osv(ctx, found, errs, pkgs); err != nil {
			for _, i := range pkgs {
				errs[i] = err
			}
		}
	})
	wg.Wait()
	kev, kerr := s.kev()
	if kerr != nil {
		r.Errors = append(r.Errors, "lista vulnerabilităților exploatate (CISA) nu e disponibilă")
	}
	for i := range found {
		f := &found[i]
		if errs[i] != nil {
			unchecked[f.Key()] = true
			if msg := errs[i].Error(); !slices.Contains(r.Errors, msg) && len(r.Errors) < 10 {
				r.Errors = append(r.Errors, msg)
			}
			continue
		}
		if len(f.Vulns) == 0 {
			continue
		}
		for j := range f.Vulns {
			v := &f.Vulns[j]
			v.Exploited = v.Exploited || kev[v.ID] || slices.ContainsFunc(v.aliases, func(a string) bool { return kev[a] })
		}
		f.finish()
		r.Findings = append(r.Findings, *f)
	}
	SortFindings(r.Findings)
	return r, unchecked
}

// SortFindings puts the worst first.
func SortFindings(l []Finding) {
	slices.SortStableFunc(l, func(a, b Finding) int {
		if x, y := a.Vulns[0].Takeover, b.Vulns[0].Takeover; x != y {
			if x {
				return -1
			}
			return 1
		}
		if n := Rank(b.Severity()) - Rank(a.Severity()); n != 0 {
			return n
		}
		if a.App != b.App {
			if a.App {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Title, b.Title)
	})
}

// --- WordPress ---

// flex reads a value that is a string, a number, a bool or null.
type flex string

func (f *flex) UnmarshalJSON(b []byte) error {
	*f = flex(strings.Trim(string(b), `"`))
	if *f == "null" || *f == "false" || *f == "0" {
		*f = ""
	}
	return nil
}

type wpCVSS struct {
	Vector string
	Score  flex
}

type wpImpact struct {
	CVSS  wpCVSS `json:"cvss"`
	CVSS3 wpCVSS `json:"cvss3"`
	CVSS4 wpCVSS `json:"cvss4"`
	KEV   flex   `json:"kev"`
}

type wpVuln struct {
	Name     string
	Operator struct {
		Min   *string `json:"min_version"`
		MinOp *string `json:"min_operator"`
		Max   *string `json:"max_version"`
		MaxOp *string `json:"max_operator"`
	}
	Source []struct{ ID, Name, Link, Description string }
	Impact json.RawMessage // an empty list when unknown
}

func inRange(cur string, bound, op *string) bool {
	if bound == nil || *bound == "" || op == nil {
		return true
	}
	n := Compare(cur, *bound)
	switch *op {
	case "lt":
		return n < 0
	case "le":
		return n <= 0
	case "gt":
		return n > 0
	case "ge":
		return n >= 0
	case "eq":
		return n == 0
	}
	return true
}

func (s *Session) wordpress(ctx context.Context, f *Finding) error {
	kind := map[string]string{EcoWP: "core", EcoPlugin: "plugin", EcoTheme: "theme"}[f.Eco]
	name := f.Name
	if f.Eco == EcoWP {
		name = f.Version // it answers for one release
	}
	var a struct {
		Error flex
		Data  *struct {
			Link   string
			Closed flex
			Vulns  []wpVuln `json:"vulnerability"`
		}
	}
	if err := s.get(ctx, s.src.WPVuln+"/"+kind+"/"+url.PathEscape(name)+"/", &a); err != nil {
		return fmt.Errorf("baza de vulnerabilități WordPress: %w", err)
	}
	if a.Error != "" || a.Data == nil {
		return errors.New("baza de vulnerabilități WordPress: răspuns neașteptat")
	}
	for _, v := range a.Data.Vulns {
		o := v.Operator
		if !inRange(f.Version, o.Min, o.MinOp) || !inRange(f.Version, o.Max, o.MaxOp) {
			continue
		}
		x := Vuln{Title: v.Name}
		for _, src := range v.Source {
			x.aliases = append(x.aliases, src.ID)
			if n := clean(src.Name); n != src.ID && (x.Title == v.Name || x.Title == "") {
				x.Title = n
			}
			if strings.HasPrefix(src.ID, "CVE-") && !strings.HasPrefix(x.ID, "CVE-") || x.ID == "" {
				x.ID, x.URL = src.ID, src.Link
			}
		}
		if x.ID == "" {
			continue
		}
		if x.Title == "" || x.Title == f.Version { // WordPress itself
			for _, src := range v.Source {
				if t := clean(strings.TrimPrefix(src.Description, "[en] ")); t != "" {
					x.Title = t
					break
				}
			}
		}
		var im wpImpact
		if json.Unmarshal(v.Impact, &im) == nil {
			for _, c := range []wpCVSS{im.CVSS3, im.CVSS4, im.CVSS} {
				if vec := parseVector(c.Vector); vec != nil {
					x.vec = vec
					if x.Score = vec.score(); x.Score == 0 {
						x.Score, _ = strconv.ParseFloat(string(c.Score), 64)
					}
					x.Severity = severityOf(x.Score)
					break
				}
			}
			x.Exploited = im.KEV != ""
		}
		if o.Max != nil && o.MaxOp != nil && *o.MaxOp == "lt" {
			x.Fixed = *o.Max
		}
		if !strings.HasPrefix(x.URL, "https://") {
			x.URL = ""
		}
		f.Vulns = append(f.Vulns, x)
	}
	if len(f.Vulns) == 0 {
		return nil
	}
	if f.Eco == EcoWP {
		var o struct {
			Offers []struct{ Current string }
		}
		if err := s.get(ctx, s.src.WPOrg+"/core/version-check/1.7/", &o); err != nil || len(o.Offers) == 0 {
			return errors.New("versiunea curentă WordPress nu se poate afla")
		}
		if cur := o.Offers[0].Current; Compare(cur, f.Version) > 0 {
			for i := range f.Vulns {
				f.Vulns[i].Fixed = cur
			}
			f.Download = "https://wordpress.org/latest.zip"
		}
	} else if strings.HasPrefix(a.Data.Link, "https://wordpress.org/") && a.Data.Closed == "" {
		f.Download = "https://downloads.wordpress.org/" + kind + "/" + url.PathEscape(f.Name) + ".zip"
	}
	return nil
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

func clean(s string) string {
	return truncate(strings.TrimSpace(html.UnescapeString(tagRe.ReplaceAllString(s, ""))), 200)
}

// --- OSV ---

type osvVuln struct {
	ID, Summary, Details string
	Withdrawn            string
	Aliases              []string
	Severity             []struct{ Type, Score string }
	References           []struct{ Type, URL string }
	DB                   struct {
		Severity string
	} `json:"database_specific"`
	Affected []struct {
		Package struct{ Name, Ecosystem string }
		Ranges  []struct {
			Type   string
			Events []struct{ Introduced, Fixed string }
		}
	}
}

const osvBatch = 500

func (s *Session) osv(ctx context.Context, found []Finding, errs []error, idx []int) error {
	comps := make([]Component, len(idx))
	for k, i := range idx {
		comps[k] = found[i].Component
	}
	ids, err := s.osvQuery(ctx, comps)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	next := map[int][]string{} // versions that fix something, by finding
	var wg sync.WaitGroup
	for k, l := range ids {
		i := idx[k]
		wg.Go(func() {
			for _, id := range l {
				var v osvVuln
				if err := s.get(ctx, s.src.OSV+"/v1/vulns/"+url.PathEscape(id), &v); err != nil {
					errs[i] = fmt.Errorf("baza OSV: %w", err)
					return
				}
				// Malicious packages (MAL-…) come without a rating.
				if v.Withdrawn == "" {
					found[i].Vulns = append(found[i].Vulns, v.vuln(found[i].Component))
					mu.Lock()
					next[i] = append(next[i], v.fixes(found[i].Component)...)
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return s.cleanTargets(ctx, found, next)
}

// cleanTargets finds, for each finding, the lowest version that fixes
// something and has no known vulnerability itself. Advisories fix several
// release lines, so the highest "fixed" may ask for a needless major update.
func (s *Session) cleanTargets(ctx context.Context, found []Finding, next map[int][]string) error {
	var asks []Component
	var owner []int
	for i, l := range next {
		slices.SortFunc(l, Compare)
		for _, v := range slices.Compact(l) {
			c := found[i].Component
			c.Version = v
			asks, owner = append(asks, c), append(owner, i)
		}
	}
	ids, err := s.osvQuery(ctx, asks)
	if err != nil {
		return err
	}
	for k, c := range asks { // each finding's versions come in order
		if f := &found[owner[k]]; f.Target == "" && len(ids[k]) == 0 {
			f.Target = c.Version
		}
	}
	return nil
}

// osvQuery returns the ids of the vulnerabilities of each component.
func (s *Session) osvQuery(ctx context.Context, comps []Component) (map[int][]string, error) {
	type query struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
		Token   string `json:"page_token,omitempty"`
	}
	ids := map[int][]string{}
	all := make([]int, len(comps))
	for i := range all {
		all[i] = i
	}
	for part := range slices.Chunk(all, osvBatch) {
		var qs []query
		for _, i := range part {
			q := query{Version: strings.TrimPrefix(comps[i].Version, "v")}
			q.Package.Name, q.Package.Ecosystem = comps[i].Name, comps[i].Eco
			qs = append(qs, q)
		}
		for page := 0; len(qs) > 0; page++ {
			if page == 50 {
				return nil, errors.New("OSV: prea multe pagini")
			}
			body, _ := json.Marshal(map[string]any{"queries": qs})
			b, err := s.do(ctx, "POST", s.src.OSV+"/v1/querybatch", body)
			if err != nil {
				return nil, fmt.Errorf("baza OSV: %w", err)
			}
			var a struct {
				Results []struct {
					Vulns []struct{ ID string }
					Next  string `json:"next_page_token"`
				}
			}
			if err := json.Unmarshal(b, &a); err != nil || len(a.Results) != len(qs) {
				return nil, errors.New("baza OSV: răspuns neașteptat")
			}
			var again []query
			var left []int
			for j, res := range a.Results {
				for _, v := range res.Vulns {
					ids[part[j]] = append(ids[part[j]], v.ID)
				}
				if res.Next != "" {
					q := qs[j]
					q.Token = res.Next
					again, left = append(again, q), append(left, part[j])
				}
			}
			qs, part = again, left
		}
	}
	return ids, nil
}

// fixes lists the package's fixed versions above c's.
func (o osvVuln) fixes(c Component) (out []string) {
	for _, a := range o.Affected {
		if a.Package.Ecosystem != c.Eco || !strings.EqualFold(a.Package.Name, c.Name) {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if r.Type != "GIT" && e.Fixed != "" && Compare(e.Fixed, c.Version) > 0 {
					out = append(out, e.Fixed)
				}
			}
		}
	}
	return out
}

func (o osvVuln) vuln(c Component) Vuln {
	v := Vuln{ID: o.ID, Title: clean(o.Summary), URL: "https://osv.dev/vulnerability/" + url.PathEscape(o.ID), aliases: append([]string{o.ID}, o.Aliases...)}
	if v.Title == "" {
		line, _, _ := strings.Cut(strings.TrimSpace(o.Details), "\n")
		v.Title = clean(line)
	}
	if !slices.ContainsFunc(o.Aliases, isCVE) {
		// Some advisories name their CVE only in the link to it.
		for _, r := range o.References {
			if id := strings.TrimPrefix(r.URL, "https://nvd.nist.gov/vuln/detail/"); r.Type == "ADVISORY" && isCVE(id) {
				o.Aliases = append(o.Aliases, id)
				v.aliases = append(v.aliases, id)
				break
			}
		}
	}
	for _, a := range o.Aliases {
		if isCVE(a) {
			v.ID = a
			break
		}
	}
	for _, s := range o.Severity {
		if vec := parseVector(s.Score); vec != nil && (v.vec == nil || strings.HasPrefix(vec["CVSS"], "3")) {
			v.vec, v.Score = vec, vec.score()
		}
	}
	switch strings.ToUpper(o.DB.Severity) {
	case "CRITICAL":
		v.Severity = Critical
	case "HIGH":
		v.Severity = High
	case "MODERATE", "MEDIUM":
		v.Severity = Medium
	case "LOW":
		v.Severity = Low
	default:
		v.Severity = severityOf(v.Score)
	}
	if strings.HasPrefix(o.ID, "MAL-") {
		v.Severity = Critical
	}
	v.Fixed = o.fixed(c)
	return v
}

func isCVE(id string) bool { return strings.HasPrefix(id, "CVE-") }

// fixed is the version that ends the range c's version is in; for lists
// where that is unclear, the next fixed version after it.
func (o osvVuln) fixed(c Component) string {
	next := ""
	for _, a := range o.Affected {
		if a.Package.Ecosystem != c.Eco || !strings.EqualFold(a.Package.Name, c.Name) {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			intro := ""
			for _, e := range r.Events {
				if e.Introduced != "" {
					intro = e.Introduced
				}
				if e.Fixed == "" || Compare(e.Fixed, c.Version) <= 0 {
					continue
				}
				if Compare(intro, c.Version) <= 0 {
					return e.Fixed
				}
				if next == "" || Compare(e.Fixed, next) < 0 {
					next = e.Fixed
				}
			}
		}
	}
	return next
}

// --- end of life ---

// runtime checks whether the PHP, Node.js or Python version still gets
// security fixes.
func (s *Session) runtime(ctx context.Context, f *Finding) error {
	var cycles []struct {
		Cycle  string
		EOL    json.RawMessage
		Latest string
	}
	if err := s.get(ctx, s.src.EOL+"/api/"+url.PathEscape(f.Name)+".json", &cycles); err != nil {
		return fmt.Errorf("lista versiunilor %s: %w", f.Title, err)
	}
	for _, c := range cycles {
		if c.Cycle != f.Version {
			continue
		}
		end := strings.Trim(string(c.EOL), `"`)
		t, err := time.Parse("2006-01-02", end)
		if end != "true" && (err != nil || !s.now.After(t.AddDate(0, 0, 1))) {
			return nil
		}
		title := f.Title + " " + f.Version + " nu mai primește actualizări de securitate"
		if err == nil {
			title += " din " + end
		}
		f.Vulns = []Vuln{{ID: "EOL-" + f.Name + "-" + f.Version, Title: title, URL: "https://endoflife.date/" + url.PathEscape(f.Name), Severity: Medium, aliases: nil}}
		return nil
	}
	return nil
}
