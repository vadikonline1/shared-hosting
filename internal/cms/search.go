package cms

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// DirectoryURL is wordpress.org's list of plugins and themes.
const DirectoryURL = "https://api.wordpress.org"

// Found is a plugin or theme on wordpress.org.
type Found struct {
	Slug, Name, Version, Author, About string
	Tested, PHP, Updated               string
	Installs                           int
	Rating                             int // percent
}

// Used says how many sites have it, for people.
func (f Found) Used() string {
	n := f.Installs
	switch {
	case n >= 1e6:
		return fmt.Sprintf("peste %d mil. de site-uri", n/1e6)
	case n >= 1000:
		return fmt.Sprintf("peste %d.%03d de site-uri", n/1000, n%1000)
	case n > 0:
		return fmt.Sprintf("peste %d site-uri", n)
	}
	return ""
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

func plain(s string, n int) string {
	s = strings.Join(strings.Fields(html.UnescapeString(tagRe.ReplaceAllString(s, " "))), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// loose is a text that the directory sometimes sends as false or an object.
type loose string

func (l *loose) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*l = loose(s)
		return nil
	}
	var o struct {
		Name string `json:"display_name"`
	}
	if json.Unmarshal(b, &o) == nil {
		*l = loose(o.Name)
	}
	return nil
}

// Search looks for plugins ("plugin") or themes ("theme") on wordpress.org.
func (c *WPCLI) Search(ctx context.Context, kind, q string) ([]Found, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	base := c.Directory
	if base == "" {
		base = DirectoryURL
	}
	v := url.Values{"action": {"query_" + kind + "s"}, "request[search]": {q}, "request[per_page]": {"12"}}
	for _, f := range []string{"description", "sections", "icons", "banners", "versions", "downloadlink", "screenshots", "contributors", "tags", "donate_link", "ratings"} {
		v.Set("request[fields]["+f+"]", "0")
	}
	for _, f := range []string{"short_description", "active_installs", "rating", "last_updated", "last_updated_time", "requires_php", "tested"} {
		v.Set("request[fields]["+f+"]", "1")
	}
	if kind == "theme" {
		v.Set("request[fields][description]", "1")
	}
	b, err := (&WordPress{}).get(ctx, base+"/"+kind+"s/info/1.2/?"+v.Encode(), 8<<20)
	if err != nil {
		return nil, fmt.Errorf("căutarea pe wordpress.org: %w", err)
	}
	type item struct {
		Slug     string  `json:"slug"`
		Name     string  `json:"name"`
		Version  loose   `json:"version"`
		Author   loose   `json:"author"`
		Short    string  `json:"short_description"`
		About    string  `json:"description"`
		Tested   loose   `json:"tested"`
		PHP      loose   `json:"requires_php"`
		Updated  loose   `json:"last_updated"`
		Installs int     `json:"active_installs"`
		Rating   float64 `json:"rating"`
	}
	var r struct{ Plugins, Themes []item }
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("căutarea pe wordpress.org: %w", err)
	}
	var out []Found
	for _, i := range append(r.Plugins, r.Themes...) {
		about := i.Short
		if about == "" {
			about = i.About
		}
		day, _, _ := strings.Cut(string(i.Updated), " ")
		out = append(out, Found{Slug: i.Slug, Name: plain(i.Name, 90), Version: plain(string(i.Version), 30), Author: plain(string(i.Author), 60), About: plain(about, 200),
			Tested: plain(string(i.Tested), 20), PHP: plain(string(i.PHP), 20), Updated: plain(day, 20), Installs: i.Installs, Rating: int(i.Rating)})
	}
	return out, nil
}
