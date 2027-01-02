package gate

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func solve(t *testing.T, key, host, q string, now time.Time) string {
	t.Helper()
	for i := range 10_000_000 {
		if a := strconv.Itoa(i); Check(key, host, q, a, now) {
			return a
		}
	}
	t.Fatal("no answer")
	return ""
}

func TestCheck(t *testing.T) {
	key, now := NewKey(), time.Now()
	q := Question(key, "a.ro", now)
	a := solve(t, key, "a.ro", q, now)
	for name, ok := range map[string]bool{
		"other host":  Check(key, "b.ro", q, a, now),
		"other key":   Check(NewKey(), "a.ro", q, a, now),
		"late":        Check(key, "a.ro", q, a, now.Add(answerTime+2*time.Second)),
		"changed":     Check(key, "a.ro", "9"+q, a, now),
		"not a time":  Check(key, "a.ro", "x", a, now),
		"from future": Check(key, "a.ro", Question(key, "a.ro", now.Add(time.Hour)), a, now),
	} {
		if ok {
			t.Error("accepted: " + name)
		}
	}
	if !Check(key, "a.ro", q, a, now.Add(time.Minute)) {
		t.Error("right answer refused")
	}
}

func TestRules(t *testing.T) {
	key, now := NewKey(), time.Now()
	r := Rules(Values(key, now))
	cond := strings.Fields(strings.Split(r, "\n")[1])
	if len(cond) != 3 {
		t.Fatalf("a space in the pattern: %q", cond)
	}
	re := regexp.MustCompile(strings.TrimPrefix(cond[2], "!"))
	v := Value(key, now)
	for c, want := range map[string]bool{
		"hpanel_gate=" + v: true, "a=b; hpanel_gate=" + v + "; c=d": true, "": false, "hpanel_gate=": false,
		"xhpanel_gate=" + v: false, "hpanel_gate=" + v + "0": false, "hpanel_gate=" + Value(NewKey(), now): false,
		"hpanel_gate=" + Value(key, now.AddDate(0, 0, 3)): false,
	} {
		if re.MatchString(c) != want {
			t.Errorf("%q: want %v", c, want)
		}
	}
	if Rules(nil) != "" {
		t.Error("rules without a gate")
	}
	if !strings.Contains(Page, "work = "+strconv.Itoa(Work)) || !strings.Contains(Page, Path) {
		t.Error("the page does not fit the constants")
	}
}
