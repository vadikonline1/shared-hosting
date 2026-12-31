package opencloud

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const oldEnv = `# OpenCloud
OC_UI_DOMAIN=cloud.vechi.ro
OC_URL=https://${OC_UI_DOMAIN}
IDM_ADMIN_PASSWORD='pa$$ word'
PROXY_TLS=false
FRONTEND_ARCHIVER_MAX_SIZE=10737418240
STORAGE_USERS_DRIVER=decomposeds3
STORAGE_USERS_DECOMPOSEDS3_ENDPOINT=https://s3.vechi.ro
STORAGE_USERS_DECOMPOSEDS3_REGION=us-west-1
STORAGE_USERS_DECOMPOSEDS3_ACCESS_KEY="key"
STORAGE_USERS_DECOMPOSEDS3_SECRET_KEY=sec=ret
STORAGE_USERS_DECOMPOSEDS3_BUCKET=fisiere
STORAGE_USERS_DECOMPOSEDS3_PROPAGATOR=sync
STORAGE_USERS_DECOMPOSEDS3_PUT_OBJECT_NUM_THREADS=4
STORAGE_USERS_PURGE_TRASH_BIN_PERSONAL_DELETE_BEFORE=5336h
STORAGE_USERS_PURGE_TRASH_BIN_PROJECT_DELETE_BEFORE=0
START_ADDITIONAL_SERVICES="notifications"
NOTIFICATIONS_SMTP_HOST=mail.vechi.ro
NOTIFICATIONS_SMTP_PORT=587
NOTIFICATIONS_SMTP_SENDER="Nor <nor@vechi.ro>"
NOTIFICATIONS_SMTP_USERNAME=nor@vechi.ro
NOTIFICATIONS_SMTP_PASSWORD=smtp-parola
NOTIFICATIONS_SMTP_ENCRYPTION=starttls
OC_INSECURE=true
NEXTCLOUD_X=1
`

func TestFromEnv(t *testing.T) {
	c, notes, err := FromEnv(oldEnv, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Storage != S3 || c.S3 != (S3Config{"https://s3.vechi.ro", "us-west-1", "fisiere", "key", "sec=ret"}) ||
		c.AdminPassword != "pa$$ word" || c.TrashPersonal != 222 || c.TrashProject != 0 || c.ArchiveGB != 10 || c.Insecure {
		t.Fatalf("%+v", c)
	}
	if !c.SMTP.On || c.SMTP.Sender != `"Nor" <nor@vechi.ro>` || c.SMTP.Password != "smtp-parola" {
		t.Fatalf("%+v", c.SMTP)
	}
	if c.Extra != "STORAGE_USERS_DECOMPOSEDS3_PUT_OBJECT_NUM_THREADS=4" {
		t.Fatalf("extra = %q", c.Extra)
	}
	all := strings.Join(notes, "\n")
	for _, w := range []string{"OC_INSECURE", "START_ADDITIONAL_SERVICES", "NEXTCLOUD_X"} {
		if !strings.Contains(all, w) {
			t.Errorf("no note about %s: %s", w, all)
		}
	}
	for _, s := range []string{"sec=ret", "smtp-parola", "pa$$"} {
		if strings.Contains(all, s) {
			t.Error("secret in a note")
		}
	}
	env := c.Env("cloud.nou.ro")
	for _, w := range []string{"OC_URL=https://cloud.nou.ro", "STORAGE_USERS_DRIVER=decomposeds3", "OC_ADD_RUN_SERVICES=notifications", "OC_INSECURE=false",
		"IDM_ADMIN_PASSWORD=pa$$ word", "STORAGE_USERS_PURGE_TRASH_BIN_PERSONAL_DELETE_BEFORE=5328h", "STORAGE_USERS_DECOMPOSEDS3_PUT_OBJECT_NUM_THREADS=4"} {
		if !slices.Contains(env, w) {
			t.Errorf("%s missing from %q", w, env)
		}
	}
	for _, bad := range []string{"", "fara egal", "A=\"neinchis"} {
		if _, _, err := FromEnv(bad, Defaults()); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := Defaults()
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.Image() != "opencloudeu/opencloud-rolling:latest" {
		t.Fatal(ok.Image())
	}
	for name, change := range map[string]func(*Config){
		"version":  func(c *Config) { c.Version = "latest@sha" },
		"channel":  func(c *Config) { c.Channel = "evil/image" },
		"password": func(c *Config) { c.AdminPassword = "scurt" },
		"newline":  func(c *Config) { c.AdminPassword = "parola-lunga\nX=1" },
		"s3":       func(c *Config) { c.Storage = S3 },
		"s3 path": func(c *Config) {
			c.Storage, c.S3 = S3, S3Config{"https://s3.ro/bucket", "r", "buc", "a", "b"}
		},
		"sender": func(c *Config) { c.SMTP = SMTPConfig{On: true, Host: "m.ro", Port: 25, Encryption: "none"} },
		"half login": func(c *Config) {
			c.SMTP = SMTPConfig{On: true, Host: "m.ro", Port: 25, Encryption: "none", Sender: "a@b.ro", User: "a"}
		},
		"extra managed": func(c *Config) { c.Extra = "OC_URL=https://x" },
		"extra path":    func(c *Config) { c.Extra = "LD_PRELOAD=/x" },
		"extra line":    func(c *Config) { c.Extra = "ceva" },
	} {
		c := Defaults()
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCheckS3(t *testing.T) {
	var calls []string
	code := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method)
		if !strings.HasPrefix(r.URL.Path, "/buc/hpanel-test-") || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ak/") {
			t.Errorf("%s %s", r.URL.Path, r.Header.Get("Authorization"))
		}
		if code != "" {
			w.WriteHeader(403)
			io.WriteString(w, "<Error><Code>"+code+"</Code></Error>")
		}
	}))
	defer srv.Close()
	c := S3Config{srv.URL, "us-east-1", "buc", "ak", "sk"}
	if err := CheckS3(context.Background(), c); err != nil || strings.Join(calls, ",") != "PUT,DELETE" {
		t.Fatal(err, calls)
	}
	code = "SignatureDoesNotMatch"
	if err := CheckS3(context.Background(), c); err == nil || !strings.Contains(err.Error(), "cheia secretă") {
		t.Fatal(err)
	}
}
