package opencloud

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var varRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// readEnv reads a file as "docker compose" reads env_file: quotes are taken
// off, and ${NAME} is replaced except between single quotes.
func readEnv(text string) (keys []string, vals map[string]string, err error) {
	vals = map[string]string{}
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || !keyRe.MatchString(k) {
			return nil, nil, fmt.Errorf("linia %d nu e de forma NUME=valoare", i+1)
		}
		expand := true
		switch {
		case strings.HasPrefix(v, `"`) || strings.HasPrefix(v, `'`):
			q := v[:1]
			end := strings.LastIndex(v[1:], q)
			if end < 0 {
				return nil, nil, fmt.Errorf("linia %d: ghilimele neînchise", i+1)
			}
			v, expand = v[1:1+end], q == `"`
		default:
			if j := strings.Index(v, " #"); j >= 0 {
				v = strings.TrimSpace(v[:j])
			}
		}
		if expand {
			v = varRe.ReplaceAllStringFunc(v, func(m string) string {
				return vals[strings.Trim(m, "${}")]
			})
		}
		if _, dup := vals[k]; !dup {
			keys = append(keys, k)
		}
		vals[k] = v
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("nu am găsit nicio variabilă")
	}
	return keys, vals, nil
}

// FromEnv reads the opencloud.env of an existing installation over the given
// settings. notes tell what was left out or read differently.
func FromEnv(text string, c Config) (_ Config, notes []string, err error) {
	keys, v, err := readEnv(text)
	if err != nil {
		return c, nil, err
	}
	note := func(f string, a ...any) { notes = append(notes, fmt.Sprintf(f, a...)) }
	has := func(k string) bool { return v[k] != "" }
	set := func(p *string, k string) {
		if has(k) {
			*p = v[k]
		}
	}
	flag := func(p *bool, k string) {
		if b, err := strconv.ParseBool(v[k]); err == nil {
			*p = b
		}
	}
	trash := func(p *int, k string) {
		if !has(k) {
			return
		}
		d, err := time.ParseDuration(v[k])
		if err != nil || d < 0 {
			note("%s nu e o durată, a rămas %d zile", k, *p)
			return
		}
		*p = int(math.Round(d.Hours() / 24))
	}
	switch v["STORAGE_USERS_DRIVER"] {
	case "decomposeds3", "s3ng":
		c.Storage = S3
	case "":
	default:
		c.Storage = Local
	}
	set(&c.S3.Endpoint, "STORAGE_USERS_DECOMPOSEDS3_ENDPOINT")
	set(&c.S3.Region, "STORAGE_USERS_DECOMPOSEDS3_REGION")
	set(&c.S3.Bucket, "STORAGE_USERS_DECOMPOSEDS3_BUCKET")
	set(&c.S3.AccessKey, "STORAGE_USERS_DECOMPOSEDS3_ACCESS_KEY")
	set(&c.S3.SecretKey, "STORAGE_USERS_DECOMPOSEDS3_SECRET_KEY")
	set(&c.AdminPassword, "IDM_ADMIN_PASSWORD")
	set(&c.Language, "OC_DEFAULT_LANGUAGE")
	flag(&c.BasicAuth, "PROXY_ENABLE_BASIC_AUTH")
	if n, err := strconv.ParseInt(v["FRONTEND_ARCHIVER_MAX_SIZE"], 10, 64); err == nil && n > 0 {
		c.ArchiveGB = int(max(1, min(1000, (n+1<<29)>>30)))
	}
	trash(&c.TrashPersonal, "STORAGE_USERS_PURGE_TRASH_BIN_PERSONAL_DELETE_BEFORE")
	trash(&c.TrashProject, "STORAGE_USERS_PURGE_TRASH_BIN_PROJECT_DELETE_BEFORE")
	if has("NOTIFICATIONS_SMTP_HOST") {
		c.SMTP.On = true
		set(&c.SMTP.Host, "NOTIFICATIONS_SMTP_HOST")
		set(&c.SMTP.Sender, "NOTIFICATIONS_SMTP_SENDER")
		set(&c.SMTP.User, "NOTIFICATIONS_SMTP_USERNAME")
		set(&c.SMTP.Password, "NOTIFICATIONS_SMTP_PASSWORD")
		set(&c.SMTP.Encryption, "NOTIFICATIONS_SMTP_ENCRYPTION")
		flag(&c.SMTP.Insecure, "NOTIFICATIONS_SMTP_INSECURE")
		if n, err := strconv.Atoi(v["NOTIFICATIONS_SMTP_PORT"]); err == nil {
			c.SMTP.Port = n
		}
	}
	if b, _ := strconv.ParseBool(v["OC_INSECURE"]); b && !c.Insecure {
		note("OC_INSECURE=true nu a fost preluat: domeniul are certificat în panou, deci OpenCloud îl poate verifica")
	}
	if has("START_ADDITIONAL_SERVICES") {
		note("START_ADDITIONAL_SERVICES e citit doar de proiectul compose oficial, nu de OpenCloud; panoul pune OC_ADD_RUN_SERVICES, care pornește notificările")
	}
	if has("IDP_PASSWORD_RESET_URI") {
		note("IDP_PASSWORD_RESET_URI nu a fost preluat: OpenCloud nu are o pagină de resetare a parolei la acea adresă. Dacă ai una separată, pune variabila la „Variabile suplimentare”")
	}
	extra := []string{}
	for _, k := range keys {
		switch {
		case managed(k), !has(k), used(k), slices.Contains([]string{"START_ADDITIONAL_SERVICES", "IDP_PASSWORD_RESET_URI", "NOTIFICATIONS_WEB_UI_URL"}, k):
		case k == "STORAGE_USERS_DECOMPOSEDS3_PROPAGATOR" && v[k] == "sync", k == "STORAGE_USERS_DECOMPOSEDS3_PUT_OBJECT_PART_SIZE" && v[k] == "0": // OpenCloud's defaults
		case !known(k):
			note("%s nu e o variabilă OpenCloud și nu a fost preluată", k)
		default:
			extra = append(extra, k+"="+v[k])
		}
	}
	if s, ok := v["OC_ADD_RUN_SERVICES"]; ok {
		for _, x := range strings.Split(s, ",") {
			if x = strings.TrimSpace(x); x != "" && x != "notifications" {
				note("serviciul suplimentar %s nu e pornit de panou", x)
			}
		}
	}
	if len(extra) > 0 {
		c.Extra = strings.Join(extra, "\n")
	}
	return c, notes, nil
}

// used: helper names that only build other values of the file.
func used(k string) bool { return k == "OC_UI_DOMAIN" || k == "OC_DOMAIN" }

// known tells OpenCloud's variables from others by the service in their name.
var knownRe = regexp.MustCompile(`^(OC|ACTIVITYLOG|ANTIVIRUS|APP_PROVIDER|APP_REGISTRY|AUDIT|AUTH|AUTHAPI|CLIENTLOG|COLLABORATION|EVENTHISTORY|FRONTEND|GATEWAY|GRAPH|GROUPS|IDM|IDP|INVITATIONS|MICRO|NATS|NOTIFICATIONS|OCDAV|OCM|OCS|POLICIES|POSTPROCESSING|PROXY|SEARCH|SETTINGS|SHARING|SSE|STORAGE|THUMBNAILS|USERLOG|USERS|WEB|WEBDAV|WEBFINGER)_[A-Z0-9_]+$`)

func known(k string) bool { return knownRe.MatchString(k) }
