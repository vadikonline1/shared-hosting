package vulnscan

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

var tokenRe = regexp.MustCompile(`[0-9]+|[a-z]+`)

// Compare orders two versions (-1, 0, 1), well enough for the version
// schemes of all the ecosystems: numbers by value, "1.0-rc1" before "1.0",
// "1.0.post1" and "1.0-p1" after it. Missing parts count as 0.
func Compare(a, b string) int {
	x, y := tokens(a), tokens(b)
	for i := 0; i < max(len(x), len(y)); i++ {
		p, q := part(x, i), part(y, i)
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	return 0
}

func tokens(v string) []string {
	v = strings.ToLower(strings.TrimSpace(v))
	v, _, _ = strings.Cut(v, "+") // build metadata
	return tokenRe.FindAllString(strings.TrimPrefix(v, "v"), -1)
}

// part is the weight of a token; words before a release are negative.
func part(t []string, i int) float64 {
	if i >= len(t) {
		return 0
	}
	if n, err := strconv.ParseFloat(t[i], 64); err == nil && !math.IsInf(n, 0) {
		return n
	}
	switch t[i] {
	case "dev":
		return -5
	case "a", "alpha", "canary", "next":
		return -4
	case "b", "beta":
		return -3
	case "rc", "c", "pre", "preview":
		return -2
	case "post", "p", "pl", "patch", "r":
		return 0.5
	}
	return -1
}

var plainRe = regexp.MustCompile(`^v?[0-9]+(\.[0-9A-Za-z]+)*([-+.][0-9A-Za-z.+-]+)?$`)

// plain reports whether v is a version, not a branch or a range.
func plain(v string) bool { return len(v) < 64 && plainRe.MatchString(v) }
