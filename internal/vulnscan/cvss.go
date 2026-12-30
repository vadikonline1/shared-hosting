package vulnscan

import (
	"math"
	"strings"
)

// vector is a parsed CVSS vector (3.x or 4.0).
type vector map[string]string

func parseVector(s string) vector {
	if !strings.HasPrefix(s, "CVSS:3") && !strings.HasPrefix(s, "CVSS:4") {
		return nil
	}
	v := vector{}
	for _, p := range strings.Split(s, "/") {
		if k, x, ok := strings.Cut(p, ":"); ok {
			v[k] = x
		}
	}
	if strings.HasPrefix(v["CVSS"], "4") {
		v["C"], v["I"], v["A"] = v["VC"], v["VI"], v["VA"]
	}
	return v
}

// openToAll: over the network, without an account or a victim's click, and
// it lets the attacker change the site.
func (v vector) openToAll() bool {
	return v["AV"] == "N" && v["PR"] == "N" && v["UI"] == "N" && v["I"] == "H"
}

// easy: it works every time, without special conditions.
func (v vector) easy() bool { return v["AC"] == "L" && (v["AT"] == "" || v["AT"] == "N") }

// score is the base score of a 3.x vector (0 for others).
func (v vector) score() float64 {
	if !strings.HasPrefix(v["CVSS"], "3") {
		return 0
	}
	changed := v["S"] == "C"
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}[v["PR"]]
	if changed && v["PR"] == "L" {
		pr = .68
	} else if changed && v["PR"] == "H" {
		pr = .5
	}
	cia := map[string]float64{"H": .56, "L": .22}
	iss := 1 - (1-cia[v["C"]])*(1-cia[v["I"]])*(1-cia[v["A"]])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return 0
	}
	s := impact + 8.22*map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}[v["AV"]]*
		map[string]float64{"L": .77, "H": .44}[v["AC"]]*pr*map[string]float64{"N": .85, "R": .62}[v["UI"]]
	if changed {
		s *= 1.08
	}
	// The specification's "round up", safe from float errors.
	n := int(math.Round(math.Min(s, 10) * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

func severityOf(score float64) string {
	switch {
	case score >= 9:
		return Critical
	case score >= 7:
		return High
	case score >= 4:
		return Medium
	case score > 0:
		return Low
	}
	return ""
}
