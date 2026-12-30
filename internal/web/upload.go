package web

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/av"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// upload stages every file in tmp/.uploads, scans it (ClamAV, when
// installed), then moves it to dir, or unpacks an archive uploaded into
// public_html (the archive itself is kept in tmp/ for 72 hours).
func (s *Server) upload(r *http.Request, site *store.Site, fm *files.FM, dir string) (string, error) {
	if !files.UploadAllowed(dir) {
		return "", files.ErrUploadDir
	}
	if r.MultipartForm == nil || len(r.MultipartForm.File["file"]) == 0 {
		return "", errors.New("alege cel puțin un fișier")
	}
	extract := r.FormValue("extract") == "1"
	inWeb := dir == "public_html" || strings.HasPrefix(dir, "public_html/")
	var placed, unpacked int
	for _, fh := range r.MultipartForm.File["file"] {
		name := path.Base(strings.ReplaceAll(fh.Filename, "\\", "/"))
		f, err := fh.Open()
		if err != nil {
			return "", err
		}
		staged, err := fm.Stage(name, f)
		f.Close()
		if err != nil {
			return "", err
		}
		if err := s.scan(r, site, fm, staged, name); err != nil {
			_ = fm.RemoveOne(staged)
			return summary(placed, unpacked), err
		}
		if extract && inWeb && files.IsArchive(name) {
			n, err := fm.Extract(staged, dir)
			unpacked += n
			// Keep the archive in tmp/ (removed after 72 hours).
			if perr := fm.Place(staged, "tmp", name); perr != nil {
				_ = fm.RemoveOne(staged)
			}
			if err != nil {
				return summary(placed, unpacked), fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		if err := fm.Place(staged, dir, name); err != nil {
			_ = fm.RemoveOne(staged)
			return summary(placed, unpacked), err
		}
		placed++
	}
	return summary(placed, unpacked), nil
}

func summary(placed, unpacked int) string {
	msg := fmt.Sprintf("%d fișier(e) încărcate", placed)
	if unpacked > 0 {
		msg += fmt.Sprintf(", %d dezarhivate (arhiva rămâne 72 de ore în tmp/)", unpacked)
	}
	return msg
}

// scan checks a staged file. An infected file is reported to the admins.
func (s *Server) scan(r *http.Request, site *store.Site, fm *files.FM, p, name string) error {
	sc := s.Sites.AV
	if !sc.On() {
		return nil
	}
	f, err := fm.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	err = sc.Scan(r.Context(), name, io.Reader(f))
	var inf *av.Infected
	if errors.As(err, &inf) && s.Sites.Notify != nil {
		go s.Sites.Notify("🦠 Fișier infectat blocat: "+site.Domain,
			fmt.Sprintf("Fișier: %s\nSemnătură: %s\nÎncărcat de: %s (IP %s), din panel. Fișierul a fost șters.", name, inf.Signature, userName(r), clientIP(r)))
	}
	return err
}

func userName(r *http.Request) string {
	if u := user(r); u != nil {
		return u.Name
	}
	return "?"
}
