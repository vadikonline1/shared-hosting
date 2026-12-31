package backup

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/files"
)

// Schedules a target can run on. Every schedule runs at the daily hour set
// in the panel, on its own days.
var Schedules = []struct {
	Key, Name string
	Keep      int
}{
	{"daily", "zilnic", 3},
	{"odd", "luni, miercuri, vineri", 5},
	{"even", "marți, joi, sâmbătă", 5},
	{"weekly", "săptămânal, duminică", 7},
}

// DefaultKeep is how many copies a schedule keeps unless set otherwise.
func DefaultKeep(schedule string) int {
	for _, s := range Schedules {
		if s.Key == schedule {
			return s.Keep
		}
	}
	return 0
}

// ScheduleName is the human name of a schedule.
func ScheduleName(schedule string) string {
	for _, s := range Schedules {
		if s.Key == schedule {
			return s.Name
		}
	}
	return schedule
}

// Due reports whether a schedule runs on day.
func Due(schedule string, day time.Weekday) bool {
	switch schedule {
	case "daily", "":
		return true
	case "odd":
		return day == time.Monday || day == time.Wednesday || day == time.Friday
	case "even":
		return day == time.Tuesday || day == time.Thursday || day == time.Saturday
	case "weekly":
		return day == time.Sunday
	}
	return false
}

// Archive names: <domain>-YYYYMMDD-HHMMSS.tar.gz in the site's backup/ dir.
var archiveRe = regexp.MustCompile(`^[a-z0-9.-]+-[0-9]{8}-[0-9]{6}\.tar\.gz$`)

// ValidArchive reports whether name is an archive hpanel made.
func ValidArchive(name string) bool { return archiveRe.MatchString(name) }

// ArchiveName is the file name of a new archive for domain.
func ArchiveName(domain string, t time.Time) string {
	return domain + "-" + t.Format("20060102-150405") + ".tar.gz"
}

// WriteArchive packs the site files (under files/, without the top-level
// entries in exclude) and the database dumps (under databases/) into dst.
// Symlinks are skipped, except those left in public_html by moved secrets and
// those of an OpenCloud (files.KeptLink): a restored site needs them. The
// archive is written to a temporary name and renamed only when complete.
// It returns the files that could not be read: they are left out.
func WriteArchive(dst, siteDir string, exclude []string, dumpDir string) (unread []string, err error) {
	tmp := filepath.Join(filepath.Dir(dst), ".partial-"+filepath.Base(dst))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	skip := map[string]bool{}
	for _, e := range exclude {
		skip[e] = true
	}
	add := func(base, prefix string, top bool) error {
		return filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(base, p)
			if errors.Is(err, fs.ErrPermission) && rel != "." {
				unread = append(unread, p)
				return nil // a directory: nothing in it is walked
			}
			if err != nil {
				return err
			}
			if rel == "." {
				return nil
			}
			if top {
				first, _, _ := strings.Cut(rel, string(filepath.Separator))
				if skip[first] || matchAny(exclude, first) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}
			if d.Type()&fs.ModeSymlink != 0 {
				// base is the site, or a directory in its public_html (backup
				// before a deploy): the whole path tells how deep p is.
				to, err := os.Readlink(p)
				if err != nil || !files.KeptLink(filepath.ToSlash(p), to) {
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				hdr, err := tar.FileInfoHeader(info, to)
				if err != nil {
					return err
				}
				hdr.Name, hdr.Uname, hdr.Gname = prefix+filepath.ToSlash(rel), "", ""
				return tw.WriteHeader(hdr)
			}
			if !(d.IsDir() || d.Type().IsRegular()) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			var src *os.File
			if !d.IsDir() {
				if src, err = os.Open(p); errors.Is(err, fs.ErrPermission) {
					unread = append(unread, p)
					return nil
				} else if err != nil {
					return err
				}
				defer src.Close()
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = prefix + filepath.ToSlash(rel)
			hdr.Uname, hdr.Gname = "", ""
			if d.IsDir() {
				hdr.Name += "/"
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			_, err = io.CopyN(tw, src, hdr.Size)
			return err
		})
	}
	if err = add(siteDir, "files/", true); err != nil {
		return unread, err
	}
	if dumpDir != "" {
		if err = add(dumpDir, "databases/", false); err != nil {
			return unread, err
		}
	}
	if err = tw.Close(); err != nil {
		return unread, err
	}
	if err = gz.Close(); err != nil {
		return unread, err
	}
	if err = f.Close(); err != nil {
		return unread, err
	}
	return unread, os.Rename(tmp, dst)
}

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

// Archives lists hpanel archives in dir, newest first.
func Archives(dir string) ([]Snapshot, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	for _, e := range ents {
		if !e.Type().IsRegular() || !ValidArchive(e.Name()) {
			continue
		}
		t := time.Time{}
		if i := strings.LastIndex(strings.TrimSuffix(e.Name(), ".tar.gz"), "-"); i > 9 {
			n := strings.TrimSuffix(e.Name(), ".tar.gz")
			t, _ = time.ParseInLocation("20060102-150405", n[i-8:], time.Local)
		}
		out = append(out, Snapshot{ID: e.Name(), ShortID: e.Name(), Time: t})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// PruneArchives keeps the newest keep archives in dir and deletes the rest.
func PruneArchives(dir string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	list, err := Archives(dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range list[min(keep, len(list)):] {
		if err := os.Remove(filepath.Join(dir, a.ID)); err == nil {
			n++
		}
	}
	return n, nil
}

// FreeSpace is what is free on the filesystem holding path (0 = unknown).
func FreeSpace(path string) uint64 {
	free, _, _ := diskSpace(path)
	return free
}

// DiskLow reports whether the filesystem holding path has less than 10% or
// less than minFree bytes free.
func DiskLow(path string, minFree uint64) bool {
	free, total, err := diskSpace(path)
	if err != nil || total == 0 {
		return false
	}
	return free < minFree || free*10 < total
}
