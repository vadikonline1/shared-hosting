package ols

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// OpenLiteSpeed has no command-line config test, so the panel checks what it
// renders before writing it (RenderAll): structure (blocks, heredocs, one
// directive per line, no control characters or stray braces from an
// interpolated value) and references (mapped vhosts exist, handlers point at
// defined extprocessors, certificate files exist).

var (
	heredocStart = regexp.MustCompile(`^[A-Za-z_]+\s+<<<([A-Za-z_]+)$`)
	blockHeader  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\s+[^\s{}]+)?\s*\{$`)
	directive    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\s+[^{}]*)?$`)
	cacheStoreRe = regexp.MustCompile(`^(/[A-Za-z0-9_.-]*[A-Za-z0-9_-])+$`)
	siteUserRe   = regexp.MustCompile(`^hp_[a-z0-9_]{1,29}$`)
	errorURLRe   = regexp.MustCompile(`^` + errorURL + `[0-9]{3}\.html$`)
	aclRe        = regexp.MustCompile(`^(ALL|[0-9a-fA-F:.]+(/[0-9]{1,3})?T?)$`)
	hostRe       = regexp.MustCompile(`^(\*|(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*)$`)
)

// Block kinds the panel generates; anything else means an interpolated value
// broke out of its directive. Only a context's accessControl and its error
// pages are nested.
var (
	mainBlocks  = map[string]bool{"virtualhost": true, "listener": true, "extprocessor": true, "accessControl": true, "module": true}
	vhostBlocks = map[string]bool{"extprocessor": true, "context": true, "websocket": true, "index": true,
		"scripthandler": true, "phpIniOverride": true, "rewrite": true, "errorpage": true, "vhssl": true, "errorlog": true, "accesslog": true, "module": true}
)

func checkKinds(name string, p *parsed, allowed map[string]bool) error {
	seen := map[string]bool{}
	for _, b := range p.blocks {
		if len(b.path) == 1 && b.head == "accessControl" && strings.HasPrefix(b.path[0], "context ") {
			if err := checkACL(name, b); err != nil {
				return err
			}
			continue
		}
		if len(b.path) == 1 && strings.HasPrefix(b.head, "errorpage ") && strings.HasPrefix(b.path[0], "context ") {
			if k, v := field(strings.Join(b.lines, "\n")); k != "url" || !errorURLRe.MatchString(v) {
				return fmt.Errorf("%s: pagină de eroare invalidă: %q", name, b.lines)
			}
			continue
		}
		if len(b.path) > 0 {
			return fmt.Errorf("%s: bloc imbricat neașteptat %q", name, b.head)
		}
		kind, _ := field(b.head)
		if !allowed[kind] {
			return fmt.Errorf("%s: bloc neașteptat %q", name, b.head)
		}
		if seen[b.head] {
			return fmt.Errorf("%s: bloc duplicat %q", name, b.head)
		}
		seen[b.head] = true
	}
	return nil
}

func checkACL(name string, b parsedBlock) error {
	for _, l := range b.lines {
		_, v := field(l)
		for _, a := range strings.Split(v, ",") {
			if a = strings.TrimSpace(a); a != "" && !aclRe.MatchString(a) {
				return fmt.Errorf("%s: adresă invalidă în accessControl: %q", name, a)
			}
		}
	}
	return nil
}

type parsed struct {
	blocks []parsedBlock // top-level and nested, in order
}

type parsedBlock struct {
	path  []string // e.g. ["listener hpanel_http"]
	head  string   // header without "{"
	lines []string // directives directly inside
}

func lintStructure(name, text string) (*parsed, error) {
	p := &parsed{}
	var stack []int // indexes into p.blocks
	heredoc := ""
	top := parsedBlock{}
	for n, raw := range strings.Split(text, "\n") {
		where := fmt.Sprintf("%s:%d", name, n+1)
		for _, c := range raw {
			if c < 0x20 && c != '\t' || c == 0x7f {
				return nil, fmt.Errorf("%s: caracter de control", where)
			}
		}
		l := strings.TrimSpace(raw)
		if heredoc != "" {
			if l == heredoc {
				heredoc = ""
			}
			continue
		}
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case l == "}":
			if len(stack) == 0 {
				return nil, fmt.Errorf("%s: '}' fără bloc deschis", where)
			}
			stack = stack[:len(stack)-1]
		case heredocStart.MatchString(l):
			heredoc = heredocStart.FindStringSubmatch(l)[1]
		case strings.HasSuffix(l, "{"):
			if !blockHeader.MatchString(l) {
				return nil, fmt.Errorf("%s: antet de bloc invalid: %q", where, l)
			}
			b := parsedBlock{head: strings.TrimSpace(strings.TrimSuffix(l, "{"))}
			for _, i := range stack {
				b.path = append(b.path, p.blocks[i].head)
			}
			p.blocks = append(p.blocks, b)
			stack = append(stack, len(p.blocks)-1)
		case directive.MatchString(l), strings.Join(strings.Fields(l), " ") == `logFormat "`+ShieldLogFormat+`"`:
			if len(stack) == 0 {
				top.lines = append(top.lines, l)
			} else {
				i := stack[len(stack)-1]
				p.blocks[i].lines = append(p.blocks[i].lines, l)
			}
		default:
			return nil, fmt.Errorf("%s: linie invalidă: %q", where, l)
		}
	}
	if heredoc != "" {
		return nil, fmt.Errorf("%s: heredoc %s neînchis", name, heredoc)
	}
	if len(stack) != 0 {
		return nil, fmt.Errorf("%s: bloc neînchis (%s)", name, p.blocks[stack[len(stack)-1]].head)
	}
	return p, nil
}

func field(line string) (key, val string) {
	k, v, _ := strings.Cut(line, " ")
	return k, strings.TrimSpace(v)
}

// Validate checks main.conf and the vhost files (name -> content) that
// main.conf includes from vhostDir.
func Validate(mainConf string, vhosts map[string]string, vhostDir string) error {
	mp, err := lintStructure("main.conf", mainConf)
	if err != nil {
		return err
	}
	if err := checkKinds("main.conf", mp, mainBlocks); err != nil {
		return err
	}
	defined := map[string]bool{}
	serverProcs := map[string]bool{} // server-level, usable from any vhost
	for _, b := range mp.blocks {
		kind, name := field(b.head)
		switch kind {
		case "accessControl":
			if err := checkACL("main.conf", b); err != nil {
				return err
			}
		case "extprocessor":
			serverProcs[name] = true
		case "virtualhost":
			defined[name] = true
			for _, l := range b.lines {
				if k, v := field(l); k == "configFile" {
					if filepath.Dir(v) != vhostDir {
						return fmt.Errorf("main.conf: %s: configFile în afara %s", name, vhostDir)
					}
					if _, ok := vhosts[filepath.Base(v)]; !ok {
						return fmt.Errorf("main.conf: %s: lipsește %s", name, filepath.Base(v))
					}
				}
			}
		}
	}
	for _, b := range mp.blocks {
		if kind, lname := field(b.head); kind == "listener" {
			for _, l := range b.lines {
				k, v := field(l)
				if k != "map" {
					continue
				}
				vh, hosts := field(v)
				if !defined[vh] {
					return fmt.Errorf("main.conf: %s: map spre vhost nedefinit %q", lname, vh)
				}
				for _, h := range strings.Split(hosts, ",") {
					if !hostRe.MatchString(strings.TrimSpace(h)) {
						return fmt.Errorf("main.conf: %s: gazdă invalidă %q", lname, strings.TrimSpace(h))
					}
				}
			}
		}
	}
	for name, text := range vhosts {
		vp, err := lintStructure(name, text)
		if err != nil {
			return err
		}
		if err := checkKinds(name, vp, vhostBlocks); err != nil {
			return err
		}
		procs := map[string]bool{}
		for n := range serverProcs {
			procs[n] = true
		}
		for _, b := range vp.blocks {
			if kind, n := field(b.head); kind == "extprocessor" {
				procs[n] = true
			}
		}
		for _, b := range vp.blocks {
			kind, _ := field(b.head)
			for _, l := range b.lines {
				k, v := field(l)
				switch {
				case kind == "context" && k == "handler":
					if !procs[v] {
						return fmt.Errorf("%s: handler spre extprocessor nedefinit %q", name, v)
					}
				case kind == "scripthandler" && k == "add":
					h, _ := field(v)
					_, proc, _ := strings.Cut(h, ":")
					if !procs[proc] {
						return fmt.Errorf("%s: scripthandler spre extprocessor nedefinit %q", name, proc)
					}
				case kind == "extprocessor" && (k == "extUser" || k == "extGroup"):
					// A site's PHP runs only as that site's own user.
					if !siteUserRe.MatchString(v) {
						return fmt.Errorf("%s: %s nepermis %q", name, k, v)
					}
				case kind == "module" && k == "enableCache" && v != "0":
					// It keeps pages marked no-store or private too.
					return fmt.Errorf("%s: enableCache nepermis", name)
				case kind == "module" && k == "storagePath":
					// OLS creates it as root.
					if !cacheStoreRe.MatchString(v) {
						return fmt.Errorf("%s: storagePath nepermis %q", name, v)
					}
				case kind == "module" && k == "modsecurity_rules_file":
					if d := filepath.Join(filepath.Dir(vhostDir), "waf"); filepath.Dir(v) != d {
						return fmt.Errorf("%s: modsecurity_rules_file în afara %s", name, d)
					}
				case kind == "vhssl" && (k == "certFile" || k == "keyFile"):
					if _, err := os.Stat(v); err != nil {
						return fmt.Errorf("%s: lipsește %s %s", name, k, v)
					}
				}
			}
		}
	}
	return nil
}
