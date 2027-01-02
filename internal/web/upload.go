package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/av"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// stagedFile is an uploaded file that waits in tmp/.uploads.
type stagedFile struct{ path, name string }

// stage copies the files of a form to tmp/.uploads: they outlive the request.
func stage(r *http.Request, fm *files.FM) ([]stagedFile, error) {
	if r.MultipartForm == nil || len(r.MultipartForm.File["file"]) == 0 {
		return nil, errors.New("alege cel puțin un fișier")
	}
	var out []stagedFile
	for _, fh := range r.MultipartForm.File["file"] {
		name := path.Base(strings.ReplaceAll(fh.Filename, "\\", "/"))
		f, err := fh.Open()
		if err == nil {
			var p string
			p, err = fm.Stage(name, f)
			f.Close()
			out = append(out, stagedFile{p, name})
		}
		if err != nil {
			unstage(fm, out)
			return nil, err
		}
	}
	return out, nil
}

// unstage removes the files that are still in tmp/.uploads.
func unstage(fm *files.FM, list []stagedFile) {
	for _, f := range list {
		if f.path != "" {
			_ = fm.RemoveOne(f.path)
		}
	}
}

// upload scans every staged file (ClamAV, when installed), then moves it to
// dir, or unpacks an archive uploaded into public_html (the archive itself is
// kept in tmp/ for 72 hours). What is not placed is removed.
func (s *Server) upload(ctx context.Context, by uploader, site *store.Site, fm *files.FM, dir string, list []stagedFile, extract bool) (string, error) {
	defer unstage(fm, list)
	inWeb := dir == "public_html" || strings.HasPrefix(dir, "public_html/")
	var placed, unpacked int
	for _, f := range list {
		if err := s.scan(ctx, by, site, fm, f.path, f.name); err != nil {
			return summary(placed, unpacked), err
		}
		if extract && inWeb && files.IsArchive(f.name) {
			n, err := fm.Extract(f.path, dir)
			unpacked += n
			// Keep the archive in tmp/ (removed after 72 hours).
			_ = fm.Place(f.path, "tmp", f.name)
			if err != nil {
				return summary(placed, unpacked), fmt.Errorf("%s: %w", f.name, err)
			}
			continue
		}
		if err := fm.Place(f.path, dir, f.name); err != nil {
			return summary(placed, unpacked), err
		}
		placed++
	}
	return summary(placed, unpacked), nil
}

// uploader is who sent a file, for the message about an infected one.
type uploader struct{ name, ip string }

func uploaderOf(r *http.Request) uploader { return uploader{userName(r), clientIP(r)} }

func summary(placed, unpacked int) string {
	msg := fmt.Sprintf("%d fișier(e) încărcate", placed)
	if unpacked > 0 {
		msg += fmt.Sprintf(", %d dezarhivate (arhiva rămâne 72 de ore în tmp/)", unpacked)
	}
	return msg
}

// scan checks a staged file. An infected file is reported to the admins.
func (s *Server) scan(ctx context.Context, by uploader, site *store.Site, fm *files.FM, p, name string) error {
	sc := s.Sites.AV
	if !sc.On() {
		return nil
	}
	f, err := fm.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	err = sc.Scan(ctx, name, io.Reader(f))
	var inf *av.Infected
	if errors.As(err, &inf) && s.Sites.Notify != nil {
		go s.Sites.Notify("🦠 Fișier infectat blocat: "+site.Domain,
			fmt.Sprintf("Fișier: %s\nSemnătură: %s\nÎncărcat de: %s (IP %s), din panel. Fișierul a fost șters.", name, inf.Signature, by.name, by.ip))
	}
	return err
}

func userName(r *http.Request) string {
	if u := user(r); u != nil {
		return u.Name
	}
	return "?"
}

// stageSQL puts the SQL or SQLite file of a form in tmp/.uploads, for the import.
func (s *Server) stageSQL(r *http.Request, site *store.Site) (string, error) {
	n := strings.ToLower(r.MultipartForm.File["file"][0].Filename)
	if !slices.ContainsFunc([]string{".sql", ".sql.gz", ".sqlite", ".sqlite3", ".db", ".db3"}, func(x string) bool { return strings.HasSuffix(n, x) }) {
		return "", errors.New("alege un fișier SQL (.sql, .sql.gz) sau SQLite (.sqlite, .db)")
	}
	fm, err := files.Open(s.Sites.OLS.SiteRoot(site.Domain))
	if err != nil {
		return "", err
	}
	defer fm.Close()
	list, err := stage(r, fm)
	if err != nil {
		return "", err
	}
	unstage(fm, list[1:])
	return list[0].path, nil
}
