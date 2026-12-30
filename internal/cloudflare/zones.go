package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Zone is a domain in the account.
type Zone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"` // active, pending, initializing, moved
	Paused      bool     `json:"paused"`
	NameServers []string `json:"name_servers"`
	Plan        struct {
		LegacyID string `json:"legacy_id"`
	} `json:"plan"`
}

// Free reports whether the zone has the limits of the Free plan.
func (z Zone) Free() bool { return z.Plan.LegacyID == "" || z.Plan.LegacyID == "free" }

// ListZones returns every domain the token can see.
func (c *Client) ListZones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	for page := 1; ; page++ {
		var list []Zone
		pages, err := c.callPages(ctx, http.MethodGet, "/zones", url.Values{
			"page": {strconv.Itoa(page)}, "per_page": {"50"}, "order": {"name"}}, nil, &list)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
		if len(list) == 0 || page >= pages {
			return out, nil
		}
	}
}

// Rule is one rule of a zone's ruleset. Ref is the name it keeps when it is
// changed; the panel knows its own rules by it.
type Rule struct {
	ID          string         `json:"id,omitempty"`
	Ref         string         `json:"ref,omitempty"`
	Description string         `json:"description,omitempty"`
	Expression  string         `json:"expression"`
	Action      string         `json:"action"`
	Params      map[string]any `json:"action_parameters,omitempty"`
	RateLimit   map[string]any `json:"ratelimit,omitempty"`
	Enabled     bool           `json:"enabled"`
}

type ruleset struct {
	ID    string `json:"id"`
	Rules []Rule `json:"rules"`
}

// PutRules makes the rules of a phase whose ref starts with prefix be exactly
// want, in that order after everybody else's, which are never touched. With
// limit > 0 only as many are kept as the plan has room for; the refs left out
// are returned.
func (c *Client) PutRules(ctx context.Context, zone, phase, prefix string, want []Rule, limit int) (skipped []string, err error) {
	base := "/zones/" + url.PathEscape(zone) + "/rulesets"
	entry := base + "/phases/" + url.PathEscape(phase) + "/entrypoint"
	var rs ruleset
	err = c.call(ctx, http.MethodGet, entry, nil, nil, &rs)
	var ae *APIError
	missing := errors.As(err, &ae) && ae.Status == http.StatusNotFound
	if err != nil && !missing {
		return nil, err
	}
	have, others := map[string]Rule{}, 0
	for _, r := range rs.Rules {
		if strings.HasPrefix(r.Ref, prefix) {
			have[r.Ref] = r
		} else {
			others++
		}
	}
	if room := max(0, limit-others); limit > 0 && len(want) > room {
		for _, r := range want[room:] {
			skipped = append(skipped, r.Ref)
		}
		want = want[:room]
	}
	if missing {
		if len(want) == 0 {
			return skipped, nil
		}
		return skipped, c.call(ctx, http.MethodPut, entry, nil, map[string]any{"rules": want}, nil)
	}
	rules := base + "/" + url.PathEscape(rs.ID) + "/rules"
	// Unwanted ones first: they may take the last free places.
	for ref, r := range have {
		if !slices.ContainsFunc(want, func(w Rule) bool { return w.Ref == ref }) {
			if err := c.call(ctx, http.MethodDelete, rules+"/"+url.PathEscape(r.ID), nil, nil, nil); err != nil {
				return skipped, err
			}
		}
	}
	for _, w := range want {
		old, ok := have[w.Ref]
		switch {
		case ok && sameRule(old, w):
		case ok:
			err = c.call(ctx, http.MethodPatch, rules+"/"+url.PathEscape(old.ID), nil, w, nil)
		default:
			err = c.call(ctx, http.MethodPost, rules, nil, w, nil)
		}
		if err != nil {
			return skipped, err
		}
	}
	return skipped, nil
}

func sameRule(a, b Rule) bool {
	a.ID, b.ID = "", ""
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// ZoneSetting reads one setting of a zone, such as "ssl".
func (c *Client) ZoneSetting(ctx context.Context, zone, name string) (string, error) {
	var out struct {
		Value any `json:"value"`
	}
	err := c.call(ctx, http.MethodGet, "/zones/"+url.PathEscape(zone)+"/settings/"+url.PathEscape(name), nil, nil, &out)
	s, _ := out.Value.(string)
	return s, err
}

// SetZoneSetting changes one setting of a zone.
func (c *Client) SetZoneSetting(ctx context.Context, zone, name, value string) error {
	return c.call(ctx, http.MethodPatch, "/zones/"+url.PathEscape(zone)+"/settings/"+url.PathEscape(name), nil, map[string]string{"value": value}, nil)
}

// PurgeCache empties the cache of a zone.
func (c *Client) PurgeCache(ctx context.Context, zone string) error {
	return c.call(ctx, http.MethodPost, "/zones/"+url.PathEscape(zone)+"/purge_cache", nil, map[string]bool{"purge_everything": true}, nil)
}

// NoPermission reports whether err means the token lacks a permission.
func NoPermission(err error) bool {
	var e *APIError
	return errors.As(err, &e) && (e.Status == http.StatusForbidden || e.Status == http.StatusUnauthorized ||
		slices.Contains(e.Codes, 10000) || slices.Contains(e.Codes, 9109))
}
