// Package vulnscan finds the software a site runs (WordPress with its
// plugins and themes, other CMSs, Composer, npm, Python and Rust packages)
// and looks its versions up in public vulnerability databases.
package vulnscan

import (
	"cmp"
	"slices"
	"strings"
)

// Ecosystems. The names of the package ones are OSV's.
const (
	EcoWP      = "wordpress"
	EcoPlugin  = "wp-plugin"
	EcoTheme   = "wp-theme"
	EcoPHP     = "Packagist"
	EcoNPM     = "npm"
	EcoPyPI    = "PyPI"
	EcoCrates  = "crates.io"
	EcoRuntime = "runtime" // PHP, Node.js or Python itself: end of life only
)

// Severities.
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
)

// Rank orders severities, the worst highest.
func Rank(sev string) int {
	switch sev {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// Component is one piece of software found in a site.
type Component struct {
	Eco     string `json:"eco"`
	Name    string `json:"name"` // as the databases know it
	Title   string `json:"title"`
	Version string `json:"version"`
	Path    string `json:"path"` // relative to the site's directory
	// App: visitors' requests reach it directly (a CMS, a plugin). A library
	// may contain a vulnerable function that the site never calls.
	App bool `json:"app,omitempty"`
}

// Key identifies the component within its site, whatever its version.
func (c Component) Key() string { return c.Eco + "|" + c.Name + "|" + c.Path }

// Vuln is a known vulnerability of a component's version.
type Vuln struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	URL      string  `json:"url"`
	Severity string  `json:"severity"`
	Score    float64 `json:"score,omitempty"`
	Fixed    string  `json:"fixed,omitempty"` // first version without it
	// Exploited: attacks were seen (CISA's catalogue).
	Exploited bool `json:"exploited,omitempty"`
	// Takeover: anyone on the Internet can take the site over through it,
	// so its site must not stay published.
	Takeover bool `json:"takeover,omitempty"`

	aliases []string
	vec     vector
}

// Finding is a vulnerable component.
type Finding struct {
	Component
	Vulns []Vuln `json:"vulns"`
	// Target is the lowest known version without vulnerabilities, or at least
	// without those of Vulns that have a fix; NoFix: at least one has none.
	Target   string `json:"target,omitempty"`
	NoFix    bool   `json:"no_fix,omitempty"`
	Download string `json:"download,omitempty"`
}

// Severity is the worst one.
func (f Finding) Severity() string {
	s := ""
	for _, v := range f.Vulns {
		if Rank(v.Severity) > Rank(s) {
			s = v.Severity
		}
	}
	return s
}

// Report is the result for one site.
type Report struct {
	Components int       `json:"components"`
	Findings   []Finding `json:"findings"`
	// Errors: what could not be searched or looked up. The report says nothing
	// about those parts, so it cannot prove that a problem is gone.
	Errors []string `json:"errors,omitempty"`
	// Unreadable are files and directories the panel may not open.
	Unreadable []string `json:"unreadable,omitempty"`
}

// finish decides which vulnerabilities are takeovers, picks the target
// version and sorts.
func (f *Finding) finish() {
	f.Vulns = merge(f.Vulns)
	clean := f.Target
	for i := range f.Vulns {
		v := &f.Vulns[i]
		if v.Severity == "" {
			v.Severity = Medium // not rated yet
		}
		v.Takeover = v.vec.openToAll() && (v.Exploited || f.App && v.Severity == Critical && v.vec.easy())
		if v.Fixed == "" {
			f.NoFix = true
		} else if f.Target == "" || Compare(v.Fixed, f.Target) > 0 {
			f.Target = v.Fixed
		}
	}
	if clean != "" {
		f.Target, f.NoFix = clean, false
	}
	slices.SortStableFunc(f.Vulns, func(a, b Vuln) int {
		if a.Takeover != b.Takeover {
			if a.Takeover {
				return -1
			}
			return 1
		}
		return cmp.Or(Rank(b.Severity)-Rank(a.Severity), cmp.Compare(b.Score, a.Score), cmp.Compare(b.ID, a.ID))
	})
}

// merge joins the entries that different databases have for one
// vulnerability: they share an id or an alias.
func merge(in []Vuln) []Vuln {
	var out []Vuln
	at := map[string]int{}
	for _, v := range in {
		ids := append([]string{v.ID}, v.aliases...)
		i, found := -1, false
		for _, id := range ids {
			if i, found = at[id]; found {
				break
			}
		}
		if !found {
			i = len(out)
			out = append(out, v)
		} else {
			o := &out[i]
			if strings.HasPrefix(v.ID, "CVE-") && !strings.HasPrefix(o.ID, "CVE-") {
				o.ID, o.URL = v.ID, v.URL
			}
			if o.Title == "" {
				o.Title = v.Title
			}
			if Rank(v.Severity) > Rank(o.Severity) {
				o.Severity, o.Score, o.vec = v.Severity, v.Score, v.vec
			}
			// Each names a version where it is fixed: only the later one is
			// sure to be.
			if v.Fixed != "" && (o.Fixed == "" || Compare(v.Fixed, o.Fixed) > 0) {
				o.Fixed = v.Fixed
			}
			o.Exploited = o.Exploited || v.Exploited
		}
		for _, id := range ids {
			at[id] = i
		}
	}
	return out
}
