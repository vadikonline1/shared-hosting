// Package opencloud turns the settings filled in on the panel's OpenCloud page
// into the environment of its container, reads the opencloud.env of an existing
// installation, and checks the S3 and SMTP accounts before they are used.
package opencloud

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Port is where OpenCloud listens in its container.
const Port = 9200

// Release channels. From April 2027 the stable releases need a subscription;
// the rolling ones stay public.
const (
	Rolling = "rolling"
	Stable  = "stable"
)

// Where the users' files are kept.
const (
	Local = "local"
	S3    = "s3"
)

// Config is everything the page can change.
type Config struct {
	Channel string `json:"channel"`
	Version string `json:"version"` // image tag

	// Storage is chosen once: OpenCloud cannot move files from one to another.
	Storage string   `json:"storage"`
	S3      S3Config `json:"s3"`

	SMTP SMTPConfig `json:"smtp"`

	// AdminPassword is only kept until the first start, which writes it in
	// OpenCloud's own user database.
	AdminPassword string `json:"admin_password,omitempty"`

	Language      string `json:"language"`
	ArchiveGB     int    `json:"archive_gb"`     // largest folder downloaded as an archive
	TrashPersonal int    `json:"trash_personal"` // days, 0 = kept for ever
	TrashProject  int    `json:"trash_project"`
	MemoryGB      int    `json:"memory_gb"`
	BasicAuth     bool   `json:"basic_auth"`
	Insecure      bool   `json:"insecure"` // accept self-signed certificates
	// BackupLive: not stopped during a backup.
	BackupLive bool   `json:"backup_live"`
	Extra      string `json:"extra"` // KEY=VALUE lines
	// ManualUpdate: new versions are installed only when somebody asks.
	ManualUpdate bool `json:"manual_update,omitempty"`
}

// S3Config is the bucket that holds the contents of the files.
type S3Config struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

// SMTPConfig is the account that sends the notifications.
type SMTPConfig struct {
	On         bool   `json:"on"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Sender     string `json:"sender"`
	User       string `json:"user"`
	Password   string `json:"password"`
	Encryption string `json:"encryption"` // starttls, ssltls, none
	Insecure   bool   `json:"insecure"`
}

// Defaults are the settings of a new installation.
func Defaults() Config {
	return Config{Channel: Rolling, Version: "latest", Storage: Local, ArchiveGB: 10, TrashPersonal: 180, MemoryGB: 2,
		S3: S3Config{Region: "us-east-1", Bucket: "opencloud"}, SMTP: SMTPConfig{Port: 587, Encryption: "starttls"}}
}

// Languages of the web page and of the e-mails, "" = English.
var Languages = []struct{ Key, Name string }{
	{"", "English"}, {"ro", "Română (parțial)"}, {"ru", "Русский"}, {"uk", "Українська"}, {"de", "Deutsch"}, {"fr", "Français"},
	{"it", "Italiano"}, {"es", "Español"}, {"pl", "Polski"},
}

var (
	tagRe    = regexp.MustCompile(`^(latest|\d{1,3}(\.\d{1,3}){0,2})$`)
	bucketRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$`)
	regionRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,40}$`)
	hostRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	keyRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)
)

// Image is the container image of the chosen version.
func (c Config) Image() string {
	name := "opencloudeu/opencloud-rolling"
	if c.Channel == Stable {
		name = "opencloudeu/opencloud"
	}
	return name + ":" + c.Version
}

func control(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

// Validate checks and tidies the settings. OpenCloud stops at the first value
// it doesn't understand, so nothing doubtful may reach it.
func (c *Config) Validate() error {
	for _, p := range []*string{&c.Version, &c.S3.Endpoint, &c.S3.Region, &c.S3.Bucket, &c.S3.AccessKey, &c.S3.SecretKey, &c.SMTP.Host, &c.SMTP.Sender, &c.SMTP.User} {
		*p = strings.TrimSpace(*p)
		if control(*p) {
			return errors.New("un câmp conține caractere nepermise")
		}
	}
	switch {
	case c.Channel != Rolling && c.Channel != Stable:
		return errors.New("canal de versiuni necunoscut")
	case !tagRe.MatchString(c.Version):
		return errors.New("versiune invalidă: latest sau un număr, de ex. 9 sau 9.3.0")
	case c.Storage != Local && c.Storage != S3:
		return errors.New("alege unde stau fișierele")
	case c.ArchiveGB < 1 || c.ArchiveGB > 1000:
		return errors.New("arhiva la descărcare: între 1 și 1000 GB")
	case c.TrashPersonal < 0 || c.TrashPersonal > 3650 || c.TrashProject < 0 || c.TrashProject > 3650:
		return errors.New("coșul de gunoi: între 0 și 3650 de zile")
	case c.MemoryGB < 1 || c.MemoryGB > 64:
		return errors.New("memoria: între 1 și 64 GB")
	case !slices.ContainsFunc(Languages, func(l struct{ Key, Name string }) bool { return l.Key == c.Language }):
		return errors.New("limbă necunoscută")
	case control(c.AdminPassword) || c.AdminPassword != "" && len(c.AdminPassword) < 8:
		return errors.New("parola administratorului: cel puțin 8 caractere")
	}
	if c.Storage == S3 {
		u, err := url.Parse(c.S3.Endpoint)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || !hostRe.MatchString(u.Hostname()) || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			return errors.New("adresa S3 trebuie să fie de forma https://s3.exemplu.ro, fără bucket")
		}
		c.S3.Endpoint = u.Scheme + "://" + u.Host
		if !regionRe.MatchString(c.S3.Region) {
			return errors.New("regiunea S3 lipsește sau e invalidă (dacă furnizorul nu are regiuni: us-east-1)")
		}
		if !bucketRe.MatchString(c.S3.Bucket) {
			return errors.New("numele bucketului S3 e invalid")
		}
		if c.S3.AccessKey == "" || c.S3.SecretKey == "" {
			return errors.New("completează cheia de acces și cheia secretă S3")
		}
	}
	if c.SMTP.On {
		s := &c.SMTP
		if !hostRe.MatchString(s.Host) || s.Port < 1 || s.Port > 65535 {
			return errors.New("serverul sau portul SMTP e invalid")
		}
		a, err := mail.ParseAddress(s.Sender)
		if err != nil {
			return errors.New("expeditorul trebuie să fie de forma OpenCloud <noreply@exemplu.ro>")
		}
		s.Sender = a.Address
		if a.Name != "" {
			s.Sender = a.String()
		}
		if s.Encryption != "starttls" && s.Encryption != "ssltls" && s.Encryption != "none" {
			return errors.New("criptare SMTP necunoscută")
		}
		if control(s.Password) || (s.User == "") != (s.Password == "") {
			return errors.New("completează și utilizatorul, și parola SMTP (sau niciuna)")
		}
	}
	_, err := c.extra()
	return err
}

// extra reads the additional variables, refusing those that have a field.
func (c Config) extra() ([][2]string, error) {
	var out [][2]string
	for i, line := range strings.Split(strings.ReplaceAll(c.Extra, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !keyRe.MatchString(k) || control(v) {
			return nil, fmt.Errorf("variabile suplimentare: linia %d nu e de forma NUME=valoare", i+1)
		}
		if managed(k) {
			return nil, fmt.Errorf("variabile suplimentare: %s se schimbă din câmpurile paginii sau e pusă de panou", k)
		}
		out = append(out, [2]string{k, v})
	}
	return out, nil
}

// fixed variables are the panel's: the address, the listener, the directories.
var fixed = []string{"OC_URL", "OC_OIDC_ISSUER", "IDP_ISS", "PROXY_OIDC_ISSUER", "PROXY_HTTP_ADDR", "PROXY_TLS", "OC_CONFIG_DIR", "OC_BASE_DATA_PATH",
	"IDM_ADMIN_PASSWORD", "ADMIN_PASSWORD", "OC_FORCE_CONFIG_OVERWRITE", "STORAGE_USERS_DRIVER", "STORAGE_SYSTEM_DRIVER",
	"PATH", "HOME", "LD_PRELOAD", "LD_LIBRARY_PATH"}

var fields = []string{"OC_INSECURE", "OC_ADD_RUN_SERVICES", "OC_DEFAULT_LANGUAGE", "FRONTEND_ARCHIVER_MAX_SIZE", "PROXY_ENABLE_BASIC_AUTH",
	"STORAGE_USERS_PURGE_TRASH_BIN_PERSONAL_DELETE_BEFORE", "STORAGE_USERS_PURGE_TRASH_BIN_PROJECT_DELETE_BEFORE",
	"STORAGE_USERS_DECOMPOSEDS3_ENDPOINT", "STORAGE_USERS_DECOMPOSEDS3_REGION", "STORAGE_USERS_DECOMPOSEDS3_BUCKET",
	"STORAGE_USERS_DECOMPOSEDS3_ACCESS_KEY", "STORAGE_USERS_DECOMPOSEDS3_SECRET_KEY",
	"NOTIFICATIONS_SMTP_HOST", "NOTIFICATIONS_SMTP_PORT", "NOTIFICATIONS_SMTP_SENDER", "NOTIFICATIONS_SMTP_USERNAME",
	"NOTIFICATIONS_SMTP_PASSWORD", "NOTIFICATIONS_SMTP_ENCRYPTION", "NOTIFICATIONS_SMTP_INSECURE", "NOTIFICATIONS_SMTP_AUTHENTICATION"}

func managed(k string) bool { return slices.Contains(fixed, k) || slices.Contains(fields, k) }

func days(n int) string {
	if n == 0 {
		return "0"
	}
	return strconv.Itoa(n*24) + "h"
}

// Env is the container's environment for an OpenCloud at https://domain.
func (c Config) Env(domain string) []string {
	env := []string{
		"OC_URL=https://" + domain,
		"PROXY_HTTP_ADDR=0.0.0.0:" + strconv.Itoa(Port),
		"PROXY_TLS=false", // the web server has the certificate
		"OC_INSECURE=" + strconv.FormatBool(c.Insecure),
		"PROXY_ENABLE_BASIC_AUTH=" + strconv.FormatBool(c.BasicAuth),
		"STORAGE_SYSTEM_DRIVER=decomposed",
		"FRONTEND_ARCHIVER_MAX_SIZE=" + strconv.FormatInt(int64(c.ArchiveGB)<<30, 10),
		"STORAGE_USERS_PURGE_TRASH_BIN_PERSONAL_DELETE_BEFORE=" + days(c.TrashPersonal),
		"STORAGE_USERS_PURGE_TRASH_BIN_PROJECT_DELETE_BEFORE=" + days(c.TrashProject),
	}
	if c.Language != "" {
		env = append(env, "OC_DEFAULT_LANGUAGE="+c.Language)
	}
	if c.AdminPassword != "" {
		env = append(env, "IDM_ADMIN_PASSWORD="+c.AdminPassword)
	}
	if c.Storage == S3 {
		env = append(env, "STORAGE_USERS_DRIVER=decomposeds3",
			"STORAGE_USERS_DECOMPOSEDS3_ENDPOINT="+c.S3.Endpoint,
			"STORAGE_USERS_DECOMPOSEDS3_REGION="+c.S3.Region,
			"STORAGE_USERS_DECOMPOSEDS3_BUCKET="+c.S3.Bucket,
			"STORAGE_USERS_DECOMPOSEDS3_ACCESS_KEY="+c.S3.AccessKey,
			"STORAGE_USERS_DECOMPOSEDS3_SECRET_KEY="+c.S3.SecretKey)
	} else {
		// Not "posix", OpenCloud's own default: that keeps what it knows about
		// files in extended attributes, which archives lose.
		env = append(env, "STORAGE_USERS_DRIVER=decomposed")
	}
	if s := c.SMTP; s.On {
		// Without the first one OpenCloud never starts the service that sends.
		env = append(env, "OC_ADD_RUN_SERVICES=notifications",
			"NOTIFICATIONS_SMTP_HOST="+s.Host,
			"NOTIFICATIONS_SMTP_PORT="+strconv.Itoa(s.Port),
			"NOTIFICATIONS_SMTP_SENDER="+s.Sender,
			"NOTIFICATIONS_SMTP_ENCRYPTION="+s.Encryption,
			"NOTIFICATIONS_SMTP_INSECURE="+strconv.FormatBool(s.Insecure))
		if s.User != "" {
			env = append(env, "NOTIFICATIONS_SMTP_USERNAME="+s.User, "NOTIFICATIONS_SMTP_PASSWORD="+s.Password, "NOTIFICATIONS_SMTP_AUTHENTICATION=auto")
		} else {
			env = append(env, "NOTIFICATIONS_SMTP_AUTHENTICATION=none")
		}
	}
	extra, _ := c.extra()
	for _, kv := range extra {
		env = append(env, kv[0]+"="+kv[1])
	}
	return env
}
