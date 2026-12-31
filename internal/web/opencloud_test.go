package web

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func (e *env) site1() *store.Site {
	s, err := e.srv.Store.Site(1)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) cloudDone() string {
	e.t.Helper()
	for i := 0; i < 200; i++ {
		if _, b := e.get("/sites/1/opencloud/state"); strings.Contains(b, `"running":false`) {
			_, b = e.get("/sites/1/opencloud")
			return b
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatal("still running")
	return ""
}

func cloudValues(more url.Values) url.Values {
	v := url.Values{"kind": {"local"}, "channel": {"rolling"}, "version": {"latest"}, "admin_password": {"parola-admin-1"},
		"smtp_port": {"587"}, "smtp_enc": {"starttls"}, "archive_gb": {"10"}, "trash_personal": {"222"}, "trash_project": {"0"},
		"memory_gb": {"2"}, "language": {"ro"}, "backup_stop": {"1"}}
	for k, x := range more {
		v[k] = x
	}
	return v
}

func newCloud(t *testing.T) *env {
	e := newEnv(t)
	e.login()
	e.srv.Sites.CloudReady = func(context.Context, string) (string, bool) { return "9.3.0", true }
	if _, body := e.post("/sites", url.Values{"domain": {"cloud.ro"}, "kind": {"opencloud"}}); !strings.Contains(body, "Instalează OpenCloud") {
		t.Fatal("creating the site does not lead to the OpenCloud page")
	}
	return e
}

func TestOpenCloud(t *testing.T) {
	e := newCloud(t)
	// Nothing runs before somebody asks for it.
	e.post("/sites/1/app/start", url.Values{})
	e.post("/sites/1/app/deploy", url.Values{})
	if len(e.apps.pulled) != 0 || len(e.apps.specs) != 0 || len(e.apps.once) != 0 {
		t.Fatalf("downloaded or started before the installation: %v %v", e.apps.pulled, e.apps.specs)
	}

	_, body := e.post("/sites/1/opencloud/import", url.Values{"env": {"IDM_ADMIN_PASSWORD=parola-veche-9\nNOTIFICATIONS_SMTP_HOST=mail.x.ro\nNOTIFICATIONS_SMTP_PASSWORD=smtp-secret-9\nOC_INSECURE=true\nSTORAGE_USERS_DRIVER=decomposeds3\nSTORAGE_USERS_DECOMPOSEDS3_SECRET_KEY=s3-secret-9"}})
	if !strings.Contains(body, "OC_INSECURE=true nu a fost preluat") || !strings.Contains(body, `value="mail.x.ro"`) || !strings.Contains(body, `value="s3" checked`) {
		t.Fatalf("import: %s", body)
	}
	for _, s := range []string{"parola-veche-9", "smtp-secret-9", "s3-secret-9"} {
		if strings.Contains(body, s) {
			t.Fatal("secret shown")
		}
	}
	if _, body = e.post("/sites/1/opencloud/install", cloudValues(url.Values{"version": {"x y"}, "smtp_host": {"alt.ro"}})); !strings.Contains(body, "versiune invalidă") || !strings.Contains(body, `value="alt.ro"`) {
		t.Fatal("a wrong form is accepted or loses what was typed")
	}

	if _, body = e.post("/sites/1/opencloud/install", cloudValues(url.Values{"smtp": {"1"}, "smtp_host": {"127.0.0.1"}, "smtp_sender": {"a@cloud.ro"}})); !strings.Contains(body, "chiar containerul") {
		t.Fatal("an address the container can't reach is accepted")
	}

	e.post("/sites/1/opencloud/install", cloudValues(nil))
	if body = e.cloudDone(); !strings.Contains(body, "Versiunea 9.3.0") || !strings.Contains(body, "Salvează și repornește") {
		t.Fatalf("install: %s", body)
	}
	s := e.apps.specs["hpapp-cloud_ro"]
	if !slices.Contains(s.Env, "OC_URL=https://cloud.ro") || !slices.Contains(s.Env, "OC_DEFAULT_LANGUAGE=ro") || s.ContainerPort != 9200 || !s.DropCaps {
		t.Fatalf("spec = %+v", s)
	}
	if strings.Contains(strings.Join(s.Env, " "), "parola-admin-1") || e.srv.Sites.Cloud(e.site1()).Config.AdminPassword != "" {
		t.Fatal("the password is kept after the installation")
	}
	if _, err := os.Stat(filepath.Join(e.root, "cloud.ro", "opencloud", "data")); err != nil {
		t.Fatal(err)
	}
	if vh := e.conff("vhosts/site_cloud_ro.conf"); !strings.Contains(vh, "127.0.0.1:20000") || strings.Contains(vh, "DS_Store") {
		t.Fatalf("vhost: wrong address, or files named .env are refused: %s", vh)
	}
	if _, body = e.get("/sites/1"); strings.Contains(body, `/app/deploy"`) || !strings.Contains(body, `href="/sites/1/opencloud"`) {
		t.Fatal("the site page offers another way to change the container")
	}
	if e.post("/sites/1/opencloud/install", cloudValues(nil)); len(e.apps.pulled) != 1 {
		t.Fatal("installed twice")
	}

	// Settings that do not start are taken back.
	e.srv.Sites.CloudReady = func(context.Context, string) (string, bool) {
		return "9.3.0", !slices.Contains(e.apps.specs["hpapp-cloud_ro"].Env, "FRONTEND_ARCHIVER_MAX_SIZE=21474836480")
	}
	e.apps.dead = true
	e.post("/sites/1/opencloud/save", cloudValues(url.Values{"archive_gb": {"20"}}))
	if body = e.cloudDone(); !strings.Contains(body, "setările nu au fost schimbate") || !strings.Contains(body, `name="archive_gb" value="10"`) {
		t.Fatalf("save: %s", body)
	}
	e.apps.dead, e.apps.noImage = false, true // somebody cleaned the images
	e.post("/sites/1/opencloud/save", cloudValues(url.Values{"archive_gb": {"30"}, "kind": {"s3"}}))
	if body = e.cloudDone(); !strings.Contains(body, `name="archive_gb" value="30"`) || !strings.Contains(body, "stau pe acest server") {
		t.Fatal("save did not work, or moved the storage")
	}

	e.post("/sites/1/opencloud/password", url.Values{"password": {"parola-noua-2"}})
	if body = e.cloudDone(); !slices.Equal(e.apps.typed, []string{"parola-noua-2", "parola-noua-2"}) || strings.Contains(body, "parola-noua-2") || !e.apps.running["hpapp-cloud_ro"] {
		t.Fatalf("password: %v", e.apps.typed)
	}
	e.post("/sites/1/opencloud/update", url.Values{"channel": {"stable"}, "version": {"9"}})
	if e.cloudDone(); e.apps.specs["hpapp-cloud_ro"].Image != "opencloudeu/opencloud:9" {
		t.Fatal("update")
	}
	if err := e.srv.Sites.PurgeCloud(context.Background(), e.site1()); err != nil || !strings.Contains(e.apps.once[len(e.apps.once)-1].Cmd[1], "purge-expired") {
		t.Fatal("trash", err)
	}

	e.post("/sites/1/delete", url.Values{"confirm": {"cloud.ro"}})
	if len(e.apps.specs) != 0 || e.srv.Store.Setting("opencloud:1") != "" {
		t.Fatal("left behind after delete")
	}
}

func TestOpenCloudInstallFails(t *testing.T) {
	e := newCloud(t)
	e.apps.onOnce = func(docker.Spec) (string, error) { return "", errors.New("disc plin") }
	e.post("/sites/1/opencloud/install", cloudValues(nil))
	if body := e.cloudDone(); !strings.Contains(body, "disc plin") || !strings.Contains(body, "Instalează OpenCloud") {
		t.Fatal("a failed installation does not say why or can't be tried again")
	}
	e.apps.onOnce = nil
	v := cloudValues(nil) // the password was kept
	v.Del("admin_password")
	e.post("/sites/1/opencloud/install", v)
	if body := e.cloudDone(); !strings.Contains(body, "Versiunea 9.3.0") {
		t.Fatal(body)
	}
}

func TestOpenCloudBackup(t *testing.T) {
	e := newCloud(t)
	e.post("/sites/1/opencloud/install", cloudValues(nil))
	e.cloudDone()
	ran := true
	e.apps.onOnce = func(docker.Spec) (string, error) { ran = e.apps.running["hpapp-cloud_ro"]; return "", nil }
	e.post("/backups/targets", url.Values{"name": {"insite"}, "kind": {"site"}, "schedule": {"daily"}, "keep": {"2"}})
	if _, body := e.post("/sites/1/backups/now", url.Values{"target": {"1"}}); !strings.Contains(body, "Backup creat") {
		t.Fatalf("backup: %s", body)
	}
	if ran {
		t.Fatal("not stopped for the backup")
	}
	if !e.apps.running["hpapp-cloud_ro"] || e.srv.Sites.Cloud(e.site1()).Paused {
		t.Fatal("not started again")
	}
}
