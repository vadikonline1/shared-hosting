package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/backup"
	"github.com/vadikonline1/shared-hosting/internal/files"
	"github.com/vadikonline1/shared-hosting/internal/sites"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// --- cron ---

func (s *Server) cronAdd(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	err := s.Sites.AddCronJob(site.ID, r.FormValue("schedule"), r.FormValue("command"))
	back(w, r, fmt.Sprintf("/sites/%d#cron", site.ID), err, "Job cron adăugat")
}

func (s *Server) cronOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "job")
	if err == nil {
		switch r.PathValue("op") {
		case "delete":
			err = s.Sites.DeleteCronJob(site.ID, id)
		case "enable":
			err = s.Sites.SetCronEnabled(site.ID, id, true)
		case "disable":
			err = s.Sites.SetCronEnabled(site.ID, id, false)
		default:
			http.NotFound(w, r)
			return
		}
	}
	back(w, r, fmt.Sprintf("/sites/%d#cron", site.ID), err, "Job cron actualizat")
}

// --- SFTP ---

func (s *Server) sftpAdd(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	err := s.Sites.AddSFTPUser(site.ID, r.FormValue("username"), r.FormValue("password"), r.FormValue("keys"))
	back(w, r, fmt.Sprintf("/sites/%d#sftp", site.ID), err, "Cont SFTP creat")
}

func (s *Server) sftpOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	id, err := idParam(r, "user")
	if err == nil {
		switch r.PathValue("op") {
		case "delete":
			err = s.Store.DeleteSFTPUser(site.ID, id)
		case "update":
			err = s.Sites.UpdateSFTPUser(site.ID, id, r.FormValue("password"), r.FormValue("keys"))
		default:
			http.NotFound(w, r)
			return
		}
	}
	back(w, r, fmt.Sprintf("/sites/%d#sftp", site.ID), err, "Cont SFTP actualizat")
}

// --- backups (global) ---

func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	targets, err := s.Store.BackupTargets()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	runs, _ := s.Store.BackupRuns(50)
	hour := s.Store.Setting(sites.SettingBackupHour)
	if hour == "" {
		hour = "3"
	}
	s.render(w, r, "backups", "Backup", map[string]any{
		"Enabled": s.Sites.Backups != nil, "Targets": targets, "Runs": runs, "Hour": hour,
		"Schedules": backup.Schedules,
	}, "", "")
}

func atoi(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func (s *Server) backupTargetAdd(w http.ResponseWriter, r *http.Request) {
	c := backup.Config{
		Path: strings.TrimSpace(r.FormValue("path")), Endpoint: strings.TrimSpace(r.FormValue("endpoint")),
		Bucket: strings.TrimSpace(r.FormValue("bucket")), Prefix: strings.TrimSpace(r.FormValue("prefix")),
		Region: strings.TrimSpace(r.FormValue("region")), AccessKey: strings.TrimSpace(r.FormValue("access_key")),
		SecretKey: strings.TrimSpace(r.FormValue("secret_key")), Folder: strings.TrimSpace(r.FormValue("folder")),
		Token: strings.TrimSpace(r.FormValue("token")),
	}
	pw, err := s.Sites.AddBackupTarget(r.Context(), r.FormValue("name"), r.FormValue("kind"), c,
		r.FormValue("schedule"), atoi(r.FormValue("keep"), 0))
	if err != nil {
		back(w, r, "/backups", err, "")
		return
	}
	if pw == "" {
		back(w, r, "/backups", nil, "Destinație adăugată: arhivele se scriu în backup/ al fiecărui site.")
		return
	}
	back(w, r, "/backups", nil, "Destinație adăugată. Parola depozitului restic: "+pw+
		" — salveaz-o în afara serverului; fără ea backup-urile nu pot fi citite.")
}

func (s *Server) backupTargetOp(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	msg := ""
	switch r.PathValue("op") {
	case "run":
		go func() {
			// Detached from the request: a run can take long.
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
			defer cancel()
			if err := s.Sites.RunBackups(ctx, id); err != nil {
				log.Printf("backup manual: %v", err)
			}
		}()
		msg = "Backup pornit în fundal; rezultatul apare în lista de rulări."
	case "schedule":
		sch, keep := r.FormValue("schedule"), atoi(r.FormValue("keep"), 0)
		if keep <= 0 {
			keep = backup.DefaultKeep(sch)
		}
		t := backup.Target{Kind: "site", Schedule: sch, KeepLast: keep}
		if err = t.Validate(); err == nil {
			err = s.Store.SetBackupTargetSchedule(id, sch, keep)
		}
		msg = "Programare actualizată"
	case "enable", "disable":
		err = s.Store.SetBackupTargetEnabled(id, r.PathValue("op") == "enable")
		msg = "Destinație actualizată"
	case "delete":
		err = s.Store.DeleteBackupTarget(id)
		msg = "Destinația a fost scoasă din panel (datele din depozit rămân)"
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, "/backups", err, msg)
}

func (s *Server) backupSchedule(w http.ResponseWriter, r *http.Request) {
	h := strings.TrimSpace(r.FormValue("hour"))
	var err error
	if n, e := strconv.Atoi(h); h != "off" && (e != nil || n < 0 || n > 23) {
		err = fmt.Errorf("ora trebuie să fie 0-23 sau off")
	} else {
		err = s.Store.SetSetting(sites.SettingBackupHour, h)
	}
	back(w, r, "/backups", err, "Programare salvată")
}

// --- backups (per site) ---

func (s *Server) siteBackups(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	targets, _ := s.Store.BackupTargets()
	type snaps struct {
		Target store.BackupTarget
		List   []backup.Snapshot
		Err    error
	}
	var out []snaps
	if s.Sites.Backups != nil {
		for _, t := range targets {
			l, err := s.Sites.Snapshots(r.Context(), t.ID, site)
			out = append(out, snaps{t, l, err})
		}
	}
	dbs, _ := s.Store.Databases(site.ID)
	s.render(w, r, "sitebackups", site.Domain+" · backup", map[string]any{"Site": site, "Snaps": out, "DBs": dbs, "WP": s.wpImportView(site)}, "", "")
}

func (s *Server) siteBackupOp(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	to := fmt.Sprintf("/sites/%d/backups", site.ID)
	tid, _ := strconv.ParseInt(r.FormValue("target"), 10, 64)
	switch r.PathValue("op") {
	case "now":
		s.long(w, r, to, "Backup "+site.Domain, site.ID, func(ctx context.Context) longDone {
			t, err := s.Store.BackupTarget(tid)
			if err == nil {
				err = s.Sites.BackupSite(ctx, t, site)
			}
			return longDone{to, "Backup creat", err}
		})
	case "restore":
		snap := r.FormValue("snapshot")
		s.long(w, r, to, "Restaurare "+site.Domain, site.ID, func(ctx context.Context) longDone {
			dir, err := s.Sites.RestoreSnapshot(ctx, tid, site, snap)
			return longDone{to, "Restaurat în " + dir + "/ (fișierele curente nu au fost atinse). Bazele de date sunt în " + dir + "/…/databases/.", err}
		})
	case "import":
		dbID, _ := strconv.ParseInt(r.FormValue("db"), 10, 64)
		file, sent := strings.TrimSpace(r.FormValue("path")), false
		if r.FormValue("from") == "db" {
			to = fmt.Sprintf("/sites/%d#db", site.ID)
		}
		if r.MultipartForm != nil && len(r.MultipartForm.File["file"]) > 0 {
			var err error
			if file, err = s.stageSQL(r, site); err != nil {
				back(w, r, to, err, "")
				return
			}
			sent = true
		}
		if file == "" {
			back(w, r, to, errors.New("alege un fișier .sql sau .sql.gz"), "")
			return
		}
		s.long(w, r, to, "Import SQL "+site.Domain, site.ID, func(ctx context.Context) longDone {
			if sent {
				defer func() {
					if fm, err := files.Open(s.Sites.OLS.SiteRoot(site.Domain)); err == nil {
						_ = fm.RemoveOne(file)
						fm.Close()
					}
				}()
			}
			return longDone{to, "Fișierul SQL a fost importat", s.Sites.ImportSQL(ctx, site, dbID, file)}
		})
	default:
		http.NotFound(w, r)
	}
}
