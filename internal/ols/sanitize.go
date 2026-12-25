package ols

import (
	"regexp"
	"strings"
)

var (
	blockStart  = regexp.MustCompile(`^\s*(listener|vhTemplate|virtualHost|virtualhost)\s+([^\s{]+)\s*\{\s*$`)
	aclStart    = regexp.MustCompile(`^\s*accessControl\s*\{\s*$`)
	addrLine    = regexp.MustCompile(`^\s*address\s+\S*:(80|443)\s*$`)
	listenersRe = regexp.MustCompile(`^\s*listeners\s+(.*)$`)
	userLine    = regexp.MustCompile(`^(\s*)(user|group)(\s+)\S*\s*$`)
	includeLine = regexp.MustCompile(`^\s*include\s+`)
)

type block struct {
	kind, name string
	lines      []string
}

// PrepareServerConfig rewrites OpenLiteSpeed's httpd_config.conf for hpanel.
// The installer runs it once, as root:
//
//   - listeners that already bind :80 or :443 are removed (distribution and
//     Docker images ship some), together with vhost templates attached to
//     them, because hpanel's own listeners take those ports;
//   - the server user and group become sitesUser, so workers and PHP never
//     run as nobody or as the panel user;
//   - the stock accessControl block is removed: OLS uses the first one, and
//     hpanel's (in main.conf) trusts Cloudflare and refuses blocked visitors;
//   - one include line for the panel-owned main.conf is added.
//
// Running it again on its own output changes nothing.
func PrepareServerConfig(conf, sitesUser, includePath string) string {
	lines := strings.Split(conf, "\n")

	// Pass 1: split into top-level blocks and loose lines.
	var items []any // string or *block
	var cur *block
	depth := 0
	for _, l := range lines {
		if cur == nil {
			if m := blockStart.FindStringSubmatch(l); m != nil {
				cur = &block{kind: m[1], name: m[2], lines: []string{l}}
				depth = 1
				continue
			}
			if aclStart.MatchString(l) {
				cur = &block{kind: "accessControl", lines: []string{l}}
				depth = 1
				continue
			}
			items = append(items, l)
			continue
		}
		cur.lines = append(cur.lines, l)
		depth += strings.Count(l, "{") - strings.Count(l, "}")
		if depth <= 0 {
			items = append(items, cur)
			cur = nil
		}
	}
	if cur != nil {
		items = append(items, cur)
	}

	// Pass 2: find listeners on 80/443.
	dropped := map[string]bool{}
	for _, it := range items {
		if b, ok := it.(*block); ok && b.kind == "listener" {
			for _, l := range b.lines {
				if addrLine.MatchString(l) {
					dropped[b.name] = true
				}
			}
		}
	}

	// Pass 3: write back without them, without templates bound to them,
	// with the right user/group and exactly one include.
	var out []string
	inc := "include " + includePath
	for _, it := range items {
		switch v := it.(type) {
		case string:
			if m := userLine.FindStringSubmatch(v); m != nil {
				v = m[1] + m[2] + m[3] + sitesUser
			}
			if includeLine.MatchString(v) && (strings.TrimSpace(v) == inc || strings.Contains(v, "hpanel/")) {
				continue
			}
			out = append(out, v)
		case *block:
			if v.kind == "accessControl" {
				continue
			}
			if v.kind == "listener" && dropped[v.name] {
				continue
			}
			if v.kind == "vhTemplate" && boundToDropped(v, dropped) {
				continue
			}
			out = append(out, v.lines...)
		}
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	out = append(out, "", inc, "")
	return strings.Join(out, "\n")
}

func boundToDropped(b *block, dropped map[string]bool) bool {
	for _, l := range b.lines {
		if m := listenersRe.FindStringSubmatch(l); m != nil {
			for _, n := range strings.Split(m[1], ",") {
				if dropped[strings.TrimSpace(n)] {
					return true
				}
			}
		}
	}
	return false
}
