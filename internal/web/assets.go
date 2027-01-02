package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"regexp"
	"testing/fstest"
)

// A new version of the panel must reach the browser with its pages: a cached
// app.js (by the browser or by Cloudflare in front) next to new HTML leaves
// buttons that do nothing. So pages ask for /static/app.js?v=<hash>.

// assetVersions maps a file under static/ to the hash of its content.
var assetVersions = func() map[string]string {
	out := map[string]string{}
	err := fs.WalkDir(staticFS, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := staticFS.ReadFile(p)
		sum := sha256.Sum256(b)
		out[p[len("static/"):]] = hex.EncodeToString(sum[:6])
		return err
	})
	if err != nil {
		panic(err) // embedded files
	}
	return out
}()

// Fonts are left out: style.css names them without a version.
var assetRe = regexp.MustCompile(`/static/([A-Za-z0-9._-]+\.(?:js|css|svg))\b`)

// versioned is the templates with the version in every asset address.
func versioned(raw fs.FS) fs.FS {
	out := fstest.MapFS{}
	err := fs.WalkDir(raw, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(raw, p)
		out[p] = &fstest.MapFile{Mode: 0o444, Data: assetRe.ReplaceAllFunc(b, func(m []byte) []byte {
			if v := assetVersions[string(m[len("/static/"):])]; v != "" {
				return append(append([]byte{}, m...), "?v="+v...)
			}
			return m
		})}
		return err
	})
	if err != nil {
		panic(err)
	}
	return out
}

// serveStatic caches an asset for good only under its own version.
func serveStatic() http.Handler {
	static, _ := fs.Sub(staticFS, "static")
	files := http.FileServerFS(static)
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := assetVersions[r.URL.Path]; v != "" {
			w.Header().Set("ETag", `"`+v+`"`)
			switch r.URL.Query().Get("v") {
			case v:
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			case "":
				w.Header().Set("Cache-Control", "no-cache")
			default: // a page of another version, during an update
				w.Header().Set("Cache-Control", "no-store")
			}
		}
		files.ServeHTTP(w, r)
	}))
}
