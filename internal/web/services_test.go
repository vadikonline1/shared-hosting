package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vadikonline1/shared-hosting/internal/services"
)

func TestServicesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	if _, body := e.get("/services"); !strings.Contains(body, "nu e disponibil") {
		t.Fatal("expected unavailable notice")
	}
	d := t.TempDir()
	spool := filepath.Join(d, "spool")
	os.Mkdir(spool, 0o755)
	sc := filepath.Join(d, "systemctl")
	os.WriteFile(sc, []byte(`#!/bin/sh
printf 'Id=lsws.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMemoryCurrent=1048576\n\nId=hpapps-docker.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMemoryCurrent=\n\nId=dovecot.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nMemoryCurrent=\n\nId=rspamd.service\nLoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n'
`), 0o755)
	e.srv.Sites.Services = &services.Controller{Spool: spool, ResultPath: filepath.Join(d, "r.json"), Systemctl: sc,
		Auto: func() bool { return e.srv.Store.Setting(SettingServicesAuto) != "off" }, Needed: e.srv.Sites.ServiceNeeds}
	_, body := e.get("/services")
	for _, want := range []string{"Server web + PHP", "Docker (rootless)", "1.0 MiB", `/services/dovecot/start`, `/services/hpapps-docker/stop`, `/services/rspamd/start`, `/services/rspamd/stop`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(body, "/services/lsws/stop") || strings.Contains(body, "/services/dovecot/stop") {
		t.Fatal("lsws or a stopped service must not be stoppable")
	}
	if _, body := e.post("/services/lsws/restart", url.Values{}); !strings.Contains(body, "Cerere trimisă") {
		t.Fatal(body)
	}
	if _, body := e.post("/services/lsws/stop", url.Values{}); strings.Contains(body, "Cerere trimisă") {
		t.Fatal("lsws stop accepted")
	}
	if _, body := e.post("/services/sshd/stop", url.Values{}); !strings.Contains(body, "necunoscut") {
		t.Fatal("sshd accepted")
	}
	// Turning automatic mode on with no app site stops Docker.
	e.post("/services/auto", url.Values{"on": {"0"}})
	if e.srv.Store.Setting(SettingServicesAuto) != "off" {
		t.Fatal("auto not off")
	}
	e.post("/services/auto", url.Values{"on": {"1"}})
	ents, _ := os.ReadDir(spool)
	var all string
	for _, f := range ents {
		b, _ := os.ReadFile(filepath.Join(spool, f.Name()))
		all += string(b)
	}
	if !strings.Contains(all, `"unit":"hpapps-docker","action":"stop"`) || !strings.Contains(all, `"unit":"lsws","action":"restart"`) {
		t.Fatal(all)
	}
}
