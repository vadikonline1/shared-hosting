package pyapp

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

var (
	// app = FastAPI(...), app: FastAPI = fastapi.FastAPI(...), at top level.
	objRe = regexp.MustCompile(`(?m)^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*((?:[A-Za-z_][A-Za-z0-9_]*\.)*)(FastAPI|Starlette|Litestar|Quart|Sanic|Flask|Bottle|App|API)\(`)
	// Plain objects by their usual names.
	plainRe   = regexp.MustCompile(`(?m)^(application|app)\s*(?::[^=\n]+)?=`)
	defRe     = regexp.MustCompile(`(?m)^(async\s+)?def\s+(application|app)\s*\(`)
	factoryRe = regexp.MustCompile(`(?m)^def\s+create_app\s*\(\s*\)|^def\s+create_app\s*\([^)]*=[^)]*\)`)
	asgiKinds = map[string]bool{"FastAPI": true, "Starlette": true, "Litestar": true, "Quart": true, "Sanic": true}
	asgiHint  = regexp.MustCompile(`(?m)^\s*(from|import)\s+(fastapi|starlette|litestar|quart|sanic)\b|get_asgi_application`)
	flaskHint = regexp.MustCompile(`(?m)^\s*(from|import)\s+(flask|bottle)\b`)
	falconRe  = regexp.MustCompile(`(?m)^\s*(from|import)\s+falcon\b`)
)

// Detect finds the web application in dir: how to serve it (ModeWSGI or
// ModeASGI) and its module:object. mode limits the search to one kind
// (ModeAuto = any). Empty target = nothing recognised.
func Detect(dir, mode string) (string, string) {
	// Django: manage.py next to a package with wsgi.py / asgi.py.
	if _, err := os.Stat(filepath.Join(dir, "manage.py")); err == nil {
		name, m := "wsgi", ModeWSGI
		if mode == ModeASGI {
			name, m = "asgi", ModeASGI
		}
		found, _ := filepath.Glob(filepath.Join(dir, "*", name+".py"))
		sort.Strings(found)
		for _, f := range found {
			pkg := filepath.Base(filepath.Dir(f))
			if t := pkg + "." + name + ":application"; targetRe.MatchString(t) {
				return m, t
			}
		}
	}
	files := []string{"main.py", "app.py", "wsgi.py", "asgi.py", "application.py", "server.py", "api.py", "run.py", "index.py",
		"app/main.py", "app/__init__.py", "src/main.py", "src/app.py"}
	for _, rel := range files {
		src := readHead(filepath.Join(dir, rel))
		if src == "" {
			continue
		}
		kind, obj := detectIn(src, strings.HasSuffix(rel, "asgi.py"))
		if obj == "" || mode != ModeAuto && mode != kind {
			continue
		}
		mod := strings.TrimSuffix(strings.TrimSuffix(rel, ".py"), "/__init__")
		return kind, strings.ReplaceAll(mod, "/", ".") + ":" + obj
	}
	return "", ""
}

func detectIn(src string, asgiFile bool) (kind, obj string) {
	for _, m := range objRe.FindAllStringSubmatch(src, -1) {
		switch {
		case asgiKinds[m[3]]:
			return ModeASGI, m[1]
		case m[3] == "Flask" || m[3] == "Bottle":
			return ModeWSGI, m[1]
		case falconRe.MatchString(src) && strings.Contains(m[2], "falcon.asgi."):
			return ModeASGI, m[1]
		case falconRe.MatchString(src) && strings.HasPrefix(m[2], "falcon."):
			return ModeWSGI, m[1]
		}
	}
	async := asgiFile || asgiHint.MatchString(src)
	kind = ModeWSGI
	if async && !flaskHint.MatchString(src) {
		kind = ModeASGI
	}
	if m := defRe.FindStringSubmatch(src); m != nil {
		if m[1] != "" {
			return ModeASGI, m[2]
		}
		return ModeWSGI, m[2]
	}
	if m := plainRe.FindStringSubmatch(src); m != nil {
		return kind, m[1]
	}
	if factoryRe.MatchString(src) {
		return kind, "create_app()"
	}
	return "", ""
}

func readHead(p string) string {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a FIFO must not block
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, 512<<10))
	return string(b)
}
