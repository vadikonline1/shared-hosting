// Package cron parses five-field cron schedules and runs site cron jobs.
//
// The runner ("hpanel cron-daemon") is started by a fixed systemd unit as
// the sites user hpsites, never as root and never as the panel user. It only
// reads a jobs file the panel writes; it cannot read panel state.
package cron

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Schedule is a parsed "min hour dom month dow" expression.
type Schedule struct {
	min, hour, dom, month, dow uint64 // bit sets
	domStar, dowStar           bool
}

var macros = map[string]string{
	"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
	"@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *",
}

// Parse accepts standard five-field cron syntax: *, lists (1,5), ranges
// (1-5), steps (*/15, 0-30/5) and the @hourly/@daily/... macros.
func Parse(expr string) (Schedule, error) {
	expr = strings.TrimSpace(expr)
	if m, ok := macros[expr]; ok {
		expr = m
	}
	f := strings.Fields(expr)
	if len(f) != 5 {
		return Schedule{}, errors.New("programarea trebuie să aibă 5 câmpuri: minut oră zi lună zi-a-săptămânii")
	}
	var s Schedule
	var err error
	bounds := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	dst := []*uint64{&s.min, &s.hour, &s.dom, &s.month, &s.dow}
	for i, field := range f {
		if *dst[i], err = parseField(field, bounds[i][0], bounds[i][1]); err != nil {
			return Schedule{}, fmt.Errorf("câmpul %d (%q): %w", i+1, field, err)
		}
	}
	if s.dow&(1<<7) != 0 { // 7 is Sunday too
		s.dow |= 1
	}
	s.domStar, s.dowStar = f[2] == "*", f[4] == "*"
	return s, nil
}

func parseField(field string, lo, hi int) (uint64, error) {
	var bits uint64
	for _, part := range strings.Split(field, ",") {
		step := 1
		if base, st, ok := strings.Cut(part, "/"); ok {
			n, err := strconv.Atoi(st)
			if err != nil || n < 1 {
				return 0, errors.New("pas invalid")
			}
			step, part = n, base
		}
		a, b := lo, hi
		switch {
		case part == "*":
		case strings.Contains(part, "-"):
			x, y, _ := strings.Cut(part, "-")
			var err1, err2 error
			a, err1 = strconv.Atoi(x)
			b, err2 = strconv.Atoi(y)
			if err1 != nil || err2 != nil || a > b {
				return 0, errors.New("interval invalid")
			}
		default:
			n, err := strconv.Atoi(part)
			if err != nil {
				return 0, errors.New("valoare invalidă")
			}
			a, b = n, n
			if step > 1 { // "5/10" means 5-hi/10
				b = hi
			}
		}
		if a < lo || b > hi {
			return 0, fmt.Errorf("în afara intervalului %d-%d", lo, hi)
		}
		for v := a; v <= b; v += step {
			bits |= 1 << uint(v)
		}
	}
	return bits, nil
}

// Due reports whether the schedule fires in the minute containing t.
func (s Schedule) Due(t time.Time) bool {
	if s.min&(1<<uint(t.Minute())) == 0 || s.hour&(1<<uint(t.Hour())) == 0 || s.month&(1<<uint(t.Month())) == 0 {
		return false
	}
	dom := s.dom&(1<<uint(t.Day())) != 0
	dow := s.dow&(1<<uint(t.Weekday())) != 0
	// Classic cron: when both day fields are restricted, either may match.
	if !s.domStar && !s.dowStar {
		return dom || dow
	}
	return dom && dow
}
