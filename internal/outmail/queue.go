package outmail

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Held is a frozen message of a site, as the panel shows it.
type Held struct {
	ID      string
	Age     string
	Size    string
	From    string // envelope sender
	To      []string
	Frozen  bool
	Site    string // slug from X-HPanel-Site ("" = not a site's mail)
	Hold    string // reason from X-HPanel-Hold
	Subject string
	HFrom   string // From: header
}

// HoldKind is the first word of the reason: "carantina" for mail held
// because the site already is in quarantine; anything else (spam,
// limita-ora, limita-zi, destinatari, limita-tranzactionale) starts one.
func (h Held) HoldKind() string {
	k, _, _ := strings.Cut(h.Hold, " ")
	return k
}

// Queue runs exim as an admin user (the panel is in Exim's group).
type Queue struct {
	Bin string // path of exim ("" = no mail server)
	// Run replaces exec for tests: it returns the output of exim args.
	Run func(ctx context.Context, args ...string) ([]byte, error)
	// Ask has root deliver ("deliver") or delete ("remove") held messages:
	// the panel itself may only read the queue.
	Ask func(action string, ids []string) error
	// Wait bounds how long to wait for root (default 30 s).
	Wait time.Duration
}

func (q *Queue) On() bool { return q != nil && (q.Bin != "" || q.Run != nil) }

var idRe = regexp.MustCompile(`^[0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4}$`)

// ValidID checks an Exim message id (old and 4.97+ formats).
func ValidID(id string) bool { return idRe.MatchString(id) }

func (q *Queue) run(ctx context.Context, args ...string) ([]byte, error) {
	if q.Run != nil {
		return q.Run(ctx, args...)
	}
	if q.Bin == "" {
		return nil, errors.New("serverul de e-mail nu e instalat")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, q.Bin, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return out, fmt.Errorf("exim %s: %s", strings.Join(args, " "), msg)
	}
	return out, nil
}

// ParseQueue reads the output of "exim -bp".
func ParseQueue(out []byte) []Held {
	var list []Held
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 3 && ValidID(f[2]) {
			h := Held{Age: f[0], Size: f[1], ID: f[2]}
			if len(f) >= 4 {
				h.From = strings.Trim(f[3], "<>")
			}
			h.Frozen = strings.Contains(line, "*** frozen ***")
			list = append(list, h)
			continue
		}
		if len(list) > 0 {
			if f[0] != "D" {
				list[len(list)-1].To = append(list[len(list)-1].To, f[len(f)-1])
			}
		}
	}
	return list
}

// parseHeaders fills Site, Hold, Subject and HFrom from "exim -Mvh".
// Spool header lines look like "NNNX Name: value" (X: flag letter or
// space), continued on lines starting with white space.
func parseHeaders(h *Held, out []byte) {
	var cur *string
	out = headerPart(out)
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && cur != nil {
			*cur += " " + strings.TrimSpace(line)
			continue
		}
		cur = nil
		m := hdrRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, val := strings.ToLower(m[2]), strings.TrimSpace(m[3])
		switch name {
		case "x-hpanel-site":
			if m[1] != "*" {
				h.Site, cur = val, &h.Site
			}
		case "x-hpanel-hold":
			if m[1] != "*" {
				h.Hold, cur = val, &h.Hold
			}
		case "subject":
			h.Subject, cur = val, &h.Subject
		case "from":
			h.HFrom, cur = val, &h.HFrom
		}
	}
}

// "019T To: x@y" ; flag "*" marks a deleted header.
var hdrRe = regexp.MustCompile(`^[0-9]{3}([A-Za-z* ])\s?([A-Za-z0-9-]+):\s?(.*)$`)

// Frozen lists the frozen messages with their hpanel headers.
func (q *Queue) Frozen(ctx context.Context) ([]Held, error) {
	out, err := q.run(ctx, "-bp")
	if err != nil {
		return nil, err
	}
	var list []Held
	for _, h := range ParseQueue(out) {
		if !h.Frozen {
			continue
		}
		if hd, err := q.run(ctx, "-Mvh", h.ID); err == nil {
			parseHeaders(&h, hd)
		}
		list = append(list, h)
		if len(list) >= 2000 {
			break
		}
	}
	return list, nil
}

// View returns the headers and the start of the body of a message.
func (q *Queue) View(ctx context.Context, id string) (Held, string, string, error) {
	h := Held{ID: id}
	if !ValidID(id) {
		return h, "", "", errors.New("id invalid")
	}
	hd, err := q.run(ctx, "-Mvh", id)
	if err != nil {
		return h, "", "", err
	}
	parseHeaders(&h, hd)
	body, _ := q.run(ctx, "-Mvb", id)
	// The first line is the spool file name ("<id>-D").
	if first, rest, ok := bytes.Cut(body, []byte("\n")); ok && bytes.HasSuffix(first, []byte("-D")) {
		body = rest
	}
	if len(body) > 64*1024 {
		body = append(body[:64*1024], []byte("\n… (trunchiat)")...)
	}
	return h, cleanHeaders(hd), string(body), nil
}

// cleanHeaders drops the spool's line prefixes and deleted headers.
func cleanHeaders(out []byte) string {
	var b strings.Builder
	skip := false
	out = headerPart(out)
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if !skip {
				b.WriteString(line + "\n")
			}
			continue
		}
		if m := spoolLineRe.FindStringSubmatch(line); m != nil {
			skip = m[1] == "*"
			if !skip {
				b.WriteString(m[2] + "\n")
			}
		}
	}
	return b.String()
}

var spoolLineRe = regexp.MustCompile(`^[0-9]{3}([A-Za-z* ]) ?(.*)$`)

// headerPart skips the spool metadata of "exim -Mvh" (everything up to the
// first empty line); output without one is returned whole.
func headerPart(out []byte) []byte {
	if i := bytes.Index(out, []byte("\n\n")); i >= 0 {
		return out[i+2:]
	}
	return out
}

// Deliver thaws messages and starts their delivery; Exim's queue runner
// tries again those that fail.
func (q *Queue) Deliver(ctx context.Context, ids ...string) error {
	return q.change(ctx, "deliver", ids)
}

// Remove deletes messages from the queue.
func (q *Queue) Remove(ctx context.Context, ids ...string) error {
	return q.change(ctx, "remove", ids)
}

// change asks root and waits until none of the messages is held any more.
func (q *Queue) change(ctx context.Context, action string, ids []string) error {
	left := map[string]bool{}
	for _, id := range ids {
		if !ValidID(id) {
			return errors.New("id invalid")
		}
		left[id] = true
	}
	if len(ids) == 0 {
		return nil
	}
	if q.Ask == nil {
		return errors.New("coada de e-mail nu poate fi schimbată din panou")
	}
	if err := q.Ask(action, ids); err != nil {
		return err
	}
	wait := q.Wait
	if wait == 0 {
		wait = 30 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		out, err := q.run(ctx, "-bp")
		if err != nil {
			return err
		}
		n := 0
		for _, h := range ParseQueue(out) {
			if h.Frozen && left[h.ID] {
				n++
			}
		}
		if n == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("serverul de e-mail nu a terminat la timp: %d din %d mesaje sunt încă reținute (vezi Servicii)", n, len(ids))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}
