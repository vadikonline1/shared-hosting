package waf

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Hit is a request that the filter found hostile.
type Hit struct {
	IP      netip.Addr
	Site    string // slug
	Blocked bool
	// Proxied: the visitor came through Cloudflare.
	Proxied   bool
	Method    string
	URI, Path string
	Kind      string // the main one
	Rules     []Rule
}

// Rule is a rule that recognised something, and where. What the visitor
// sent is never kept: it may be a password.
type Rule struct {
	ID    int
	Where string // "ARGS:q"
}

type auditLine struct {
	Transaction struct {
		ClientIP string `json:"client_ip"`
		Request  struct {
			Method string `json:"method"`
			URI    string `json:"uri"`
		} `json:"request"`
		Messages []struct {
			Message string `json:"message"`
			Details struct {
				Match    string `json:"match"`
				RuleID   string `json:"ruleId"`
				Data     string `json:"data"`
				Severity string `json:"severity"`
			} `json:"details"`
		} `json:"messages"`
	} `json:"transaction"`
}

var (
	againstRe = regexp.MustCompile("against variable `([A-Z_]+(?::[^`' ]{1,80})?)'")
	withinRe  = regexp.MustCompile(`found within ([A-Z_]+(?::[^ :]{1,80})?): `)
)

// Parse reads a line of ModSecurity's log. Requests with a few oddities that
// do not make an attack have no verdict of a site and are left out.
func Parse(line string) (Hit, bool) {
	var a auditLine
	if !strings.Contains(line, verdict) || json.Unmarshal([]byte(line), &a) != nil {
		return Hit{}, false
	}
	t := a.Transaction
	ip, err := netip.ParseAddr(t.ClientIP)
	if err != nil || ip.Zone() != "" {
		return Hit{}, false
	}
	h := Hit{IP: ip.Unmap(), Method: t.Request.Method, URI: t.Request.URI}
	h.Path, _, _ = strings.Cut(h.URI, "?")
	kinds := map[string]int{}
	for _, m := range t.Messages {
		id, _ := strconv.Atoi(m.Details.RuleID)
		if id == ruleVerdict && m.Message == verdict {
			f := strings.SplitN(m.Details.Data, " ", 3)
			if len(f) < 2 {
				return Hit{}, false
			}
			h.Site, h.Blocked = f[0], f[1] == Block
			if len(f) == 3 {
				cf, err := netip.ParseAddr(strings.TrimSpace(f[2]))
				h.Proxied = err == nil && cf.Unmap() == h.IP
			}
			continue
		}
		k := kindOf(id)
		if k == "" {
			continue
		}
		r := Rule{ID: id}
		if w := againstRe.FindStringSubmatch(m.Details.Match); w != nil {
			r.Where = w[1]
		} else if w := withinRe.FindStringSubmatch(m.Details.Data); w != nil {
			r.Where = w[1]
		}
		if !slices.ContainsFunc(h.Rules, func(o Rule) bool { return o.ID == id }) {
			h.Rules = append(h.Rules, r)
		}
		kinds[k] += map[string]int{"0": 5, "1": 5, "2": 5, "3": 4, "4": 3, "5": 2}[m.Details.Severity]
	}
	if h.Site == "" || len(h.Rules) == 0 {
		return Hit{}, false
	}
	for _, k := range Kinds { // the first of the highest
		if kinds[k.Key] > kinds[h.Kind] {
			h.Kind = k.Key
		}
	}
	return h, true
}
