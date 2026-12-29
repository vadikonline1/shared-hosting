package outmail

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Spam analysis of one sender (a site, a mailbox or a local user) over the
// last 24 hours. Every sign gives points; the sum gives the level. Volume
// alone never reaches LevelSpam: that takes spam content, refusals or dead
// addresses as well (see TestAnalyzeVolumeAloneIsNotSpam).
const (
	LevelSuspect = "suspect"
	LevelSpam    = "spam"

	suspectPoints = 3
	spamPoints    = 8

	// SpamScore is the rspamd score from which a message looks like spam.
	// A plain PHP mail() without Date and Message-ID already gets about 6.
	SpamScore = 10
)

// SentMail is a message of the analyzed sender.
type SentMail struct {
	At      time.Time
	Subject string
	HFrom   string
	Score   *float64
	Trans   bool // transactional: allowed in volume
	Limit   int  // recipients refused over the mailbox limit
	Rcpts   []SentRcpt
	NRcpt   int
}

// SentRcpt is one recipient and what its server answered.
type SentRcpt struct{ Addr, State, Detail string }

// Verdict is the result of an analysis.
type Verdict struct {
	Points  int
	Level   string // "" = nothing unusual
	Reasons []string
}

// Baseline is the sender's usual volume: recipients per day before the
// last 24 hours. Days < 3 means there is not enough history to compare.
type Baseline struct {
	Days   float64
	PerDay float64
}

var (
	digitsRe = regexp.MustCompile(`[0-9]+`)
	spamRe   = regexp.MustCompile(`(?i)\bspam|\bblock(ed|list)|blacklist|\bdnsbl\b|\brbl\b|spamhaus|barracuda|reputation|unsolicited|bulk mail|\b5\.7\.1\b.*(content|policy)|suspicio`)
)

// Analyze scores the mail of one sender. own reports whether a domain is
// hosted here (a From: address of another domain is a sign of forgery).
func Analyze(now time.Time, mails []SentMail, base Baseline, own func(domain string) bool) Verdict {
	var v Verdict
	add := func(points int, format string, args ...any) {
		v.Points += points
		v.Reasons = append(v.Reasons, fmt.Sprintf(format, args...))
	}
	var spammy, done, failed, refused, foreign, limited, hour int
	var maxScore float64
	foreignAddrs := map[string]bool{}
	bySubject := map[string]map[string]bool{}
	for _, m := range mails {
		limited += m.Limit
		if m.Score != nil && *m.Score >= SpamScore {
			spammy++
			maxScore = max(maxScore, *m.Score)
		}
		if _, d, ok := strings.Cut(m.HFrom, "@"); ok && !own(d) {
			foreign++
			foreignAddrs[m.HFrom] = true
		}
		recent := m.At.After(now.Add(-time.Hour)) && !m.Trans && m.Limit == 0
		if recent {
			hour += max(m.NRcpt, len(m.Rcpts))
		}
		subj := strings.TrimSpace(digitsRe.ReplaceAllString(strings.ToLower(m.Subject), "#"))
		for _, r := range m.Rcpts {
			switch r.State {
			case "sent":
				done++
			case "failed":
				done++
				failed++
			}
			if (r.State == "failed" || r.State == "deferred") && spamRe.MatchString(r.Detail) {
				refused++
			}
			if recent {
				if bySubject[subj] == nil {
					bySubject[subj] = map[string]bool{}
				}
				bySubject[subj][r.Addr] = true
			}
		}
	}

	switch {
	case spammy >= 10:
		add(5, "%d mesaje cu conținut de spam (scor rspamd până la %.1f)", spammy, maxScore)
	case spammy >= 3:
		add(3, "%d mesaje cu conținut de spam (scor rspamd până la %.1f)", spammy, maxScore)
	}
	switch {
	case refused >= 10:
		add(6, "%d destinatari refuzați de serverele lor ca spam sau IP blocat", refused)
	case refused >= 3:
		add(4, "%d destinatari refuzați de serverele lor ca spam sau IP blocat", refused)
	}
	if done > 0 {
		pct := failed * 100 / done
		switch {
		case failed >= 30 && pct >= 30:
			add(5, "%d din %d destinatari (%d%%) nu au putut primi mesajul: listă de adrese vechi sau cumpărată", failed, done, pct)
		case failed >= 10 && pct >= 20:
			add(3, "%d din %d destinatari (%d%%) nu au putut primi mesajul: adrese inexistente", failed, done, pct)
		}
	}
	if limited > 0 {
		add(3, "limita pe oră a căsuței depășită: %d destinatari refuzați", limited)
	}
	top, topN := "", 0
	for s, rcpts := range bySubject {
		if len(rcpts) > topN || len(rcpts) == topN && s < top {
			top, topN = s, len(rcpts)
		}
	}
	if top == "" {
		top = "(fără subiect)"
	}
	switch {
	case topN >= 100:
		add(3, "același subiect către %d adrese diferite într-o oră: „%s”", topN, top)
	case topN >= 30:
		add(2, "același subiect către %d adrese diferite într-o oră: „%s”", topN, top)
	}
	if base.Days >= 3 && hour >= 50 && float64(hour) >= 3*base.PerDay {
		add(2, "%d destinatari într-o oră, față de media de %.0f pe zi", hour, base.PerDay)
	}
	if foreign >= 10 {
		list := make([]string, 0, len(foreignAddrs))
		for a := range foreignAddrs {
			list = append(list, a)
		}
		sort.Strings(list)
		if len(list) > 3 {
			list = append(list[:3], "…")
		}
		add(2, "%d mesaje cu expeditor din alte domenii: %s", foreign, strings.Join(list, ", "))
	}

	switch {
	case v.Points >= spamPoints:
		v.Level = LevelSpam
	case v.Points >= suspectPoints:
		v.Level = LevelSuspect
	}
	return v
}
