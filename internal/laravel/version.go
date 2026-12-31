package laravel

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	termRe  = regexp.MustCompile(`^(\^|~|>=|<=|>|<|==|=|!=)?\s*v?(\d+)(?:\.(\d+|\*))?(?:\.(\d+|\*))?(?:\.\*)?(?:[-@+].*)?$`)
	spaceRe = regexp.MustCompile(`(\^|~|[<>=!]+)\s+`)
)

type ver [3]int

func (a ver) cmp(b ver) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// AllowsPHP reports whether a Composer constraint ("^8.2", ">=8.1 <8.5",
// "^7.4|^8.0") accepts a PHP version such as "8.3". The panel knows only the
// first two numbers, so the newest patch is assumed. What it cannot read is
// accepted: Composer decides then.
func AllowsPHP(constraint, version string) bool {
	constraint = strings.TrimSpace(constraint)
	if constraint == "" || constraint == "*" {
		return true
	}
	var v ver
	a, b, _ := strings.Cut(version, ".")
	v[0], _ = strconv.Atoi(a)
	v[1], _ = strconv.Atoi(b)
	v[2] = 999
	for _, alt := range strings.Split(strings.ReplaceAll(constraint, "||", "|"), "|") {
		if strings.Contains(alt, " - ") {
			return true
		}
		ok := true
		for _, t := range strings.FieldsFunc(spaceRe.ReplaceAllString(alt, "$1"), func(r rune) bool { return r == ' ' || r == ',' }) {
			m := termRe.FindStringSubmatch(t)
			if m == nil {
				return true
			}
			ok = ok && term(m, v)
		}
		if ok {
			return true
		}
	}
	return false
}

func term(m []string, v ver) bool {
	var lo ver
	parts := 1
	lo[0], _ = strconv.Atoi(m[2])
	for i, s := range m[3:5] {
		if s == "" || s == "*" {
			break
		}
		lo[i+1], _ = strconv.Atoi(s)
		parts++
	}
	next := func(i int) ver { // the first version with a larger number i
		n := ver{}
		copy(n[:], lo[:i+1])
		n[i]++
		return n
	}
	switch m[1] {
	case "^":
		return v.cmp(lo) >= 0 && v.cmp(next(0)) < 0
	case "~":
		return v.cmp(lo) >= 0 && v.cmp(next(max(parts-2, 0))) < 0
	case ">=":
		return v.cmp(lo) >= 0
	case ">":
		return v.cmp(lo) > 0
	case "<=":
		return v[0] == lo[0] && v[1] == lo[1] || v.cmp(lo) <= 0
	case "<":
		return v[0] == lo[0] && v[1] == lo[1] && lo[2] > 0 || v.cmp(lo) < 0
	case "!=":
		return true
	}
	return v.cmp(lo) >= 0 && v.cmp(next(parts-1)) < 0 || v[0] == lo[0] && v[1] == lo[1]
}
