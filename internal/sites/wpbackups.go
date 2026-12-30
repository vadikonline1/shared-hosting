package sites

import (
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// wpBackupDirs are where a backup may be put through SFTP. Files in tmp/ go
// after 72 hours.
var wpBackupDirs = []string{"backup", "tmp"}

func isWPDump(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".sql") || strings.HasSuffix(n, ".sql.gz")
}

// WPBackup is an archive with a site's files and the dump that goes with it.
type WPBackup struct {
	Path string // relative to the site
	Size int64
	Time time.Time
	Dump string // "" = no dump with this name
}

// IsOf reports whether the backup is named after a domain.
func (b WPBackup) IsOf(domain string) bool { return wpBase(b.Path) == wpBase(domain) }

// wpBase is a backup's name as FastPanel writes it in a database name:
// "utilitati.md.tar.gz" and "utilitati_md.sql.gz" both give "utilitati_md".
func wpBase(p string) string {
	n := strings.ToLower(path.Base(p))
	for _, x := range []string{".gz", ".tar", ".tgz", ".zip", ".sql"} {
		n = strings.TrimSuffix(n, x)
	}
	n = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, n)
	return strings.Trim(n, "_")
}

// matchDump finds the dump of an archive by name: the same name, or else the
// longest database name that is the start of the domain (exemplu_ for
// exemplu.md). A dump whose own archive is there too is not taken by
// another one.
func matchDump(archive string, archives, dumps []string) string {
	base, best := wpBase(archive), ""
	for _, d := range dumps {
		b := wpBase(d)
		if b == "" {
			continue
		}
		if b == base {
			return d
		}
		if !strings.HasPrefix(base, b+"_") || best != "" && len(b) <= len(wpBase(best)) {
			continue
		}
		if !slices.ContainsFunc(archives, func(a string) bool { return wpBase(a) == b }) {
			best = d
		}
	}
	return best
}

// WPBackups lists the backups in the site's backup/ and tmp/, newest first,
// and all the SQL dumps there.
func (m *Manager) WPBackups(site *store.Site) (list []WPBackup, dumps []string) {
	fm, err := files.Open(m.OLS.SiteRoot(site.Domain))
	if err != nil {
		return nil, nil
	}
	defer fm.Close()
	for _, dir := range wpBackupDirs {
		ents, _ := fm.ReadDir(dir)
		sort.Slice(ents, func(i, j int) bool { return ents[i].ModTime().After(ents[j].ModTime()) })
		for _, e := range ents {
			p := dir + "/" + e.Name()
			switch {
			case !e.Mode().IsRegular(), backup.ValidArchive(e.Name()): // the panel's own copies
			case isWPDump(e.Name()):
				dumps = append(dumps, p)
			case files.IsArchive(e.Name()):
				list = append(list, WPBackup{Path: p, Size: e.Size(), Time: e.ModTime()})
			}
		}
	}
	names := make([]string, len(list))
	for i := range list {
		names[i] = list[i].Path
	}
	for i := range list {
		list[i].Dump = matchDump(list[i].Path, names, dumps)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Time.After(list[j].Time) })
	return list, dumps
}
