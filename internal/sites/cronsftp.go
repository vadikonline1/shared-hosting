package sites

import (
	"errors"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/cron"
	"github.com/vadikonline1/shared-hosting/internal/sftpd"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// --- cron ---

func (m *Manager) AddCronJob(siteID int64, schedule, command string) error {
	schedule, command = strings.TrimSpace(schedule), strings.TrimSpace(command)
	if _, err := cron.Parse(schedule); err != nil {
		return err
	}
	if command == "" || len(command) > 2000 || strings.ContainsAny(command, "\x00\r") {
		return errors.New("comanda e obligatorie (max 2000 caractere)")
	}
	if _, err := m.Store.Site(siteID); err != nil {
		return err
	}
	if err := m.Store.CreateCronJob(&store.CronJob{SiteID: siteID, Schedule: schedule, Command: command, Enabled: true}); err != nil {
		return err
	}
	return m.WriteCron()
}

func (m *Manager) SetCronEnabled(siteID, id int64, on bool) error {
	if err := m.Store.SetCronEnabled(siteID, id, on); err != nil {
		return err
	}
	return m.WriteCron()
}

func (m *Manager) DeleteCronJob(siteID, id int64) error {
	if err := m.Store.DeleteCronJob(siteID, id); err != nil {
		return err
	}
	return m.WriteCron()
}

// WriteCron regenerates the jobs file the cron daemon reads.
func (m *Manager) WriteCron() error {
	if m.CronFile == "" {
		return nil
	}
	jobs, err := m.Store.CronJobs(0)
	if err != nil {
		return err
	}
	all, err := m.Store.Sites()
	if err != nil {
		return err
	}
	domains := map[int64]string{}
	users := map[int64]string{}
	phpDir, phpIni := map[int64]string{}, map[int64]string{}
	for _, s := range all {
		domains[s.ID] = s.Domain
		users[s.ID] = m.siteUser(&s)
		if b := m.phpBinary(s.PHPVersion); b != "" && s.Kind == "php" {
			phpDir[s.ID] = filepath.Dir(b)
		}
		phpIni[s.ID] = m.phpScanDir(&s)
	}
	f := cron.File{PathExtra: m.CronPathExt, SitesRoot: m.OLS.SitesRoot}
	for _, j := range jobs {
		d, ok := domains[j.SiteID]
		if !ok || !j.Enabled {
			continue
		}
		f.Jobs = append(f.Jobs, cron.Job{ID: j.ID, Site: d, Dir: m.OLS.SiteRoot(d), Schedule: j.Schedule, Command: j.Command, PHPDir: phpDir[j.SiteID], PHPIni: phpIni[j.SiteID], User: users[j.SiteID]})
	}
	return cron.Write(m.CronFile, f)
}

// --- SFTP ---

// AddSFTPUser creates a virtual SFTP account locked to the site. At least
// a password (min 12 characters) or one public key is required.
func (m *Manager) AddSFTPUser(siteID int64, username, password, keys string) error {
	username = strings.TrimSpace(username)
	if !sftpd.UsernameOK(username) {
		return errors.New("utilizator invalid: 3-32 caractere, litere mici, cifre, . _ -, începe cu literă")
	}
	hash, err := sftpHash(password)
	if err != nil {
		return err
	}
	if err := sftpd.ValidateKeys(keys); err != nil {
		return err
	}
	if hash == "" && strings.TrimSpace(keys) == "" {
		return errors.New("setează o parolă sau o cheie publică")
	}
	if _, err := m.Store.Site(siteID); err != nil {
		return err
	}
	err = m.Store.CreateSFTPUser(&store.SFTPUser{SiteID: siteID, Username: username, PasswordHash: hash, AuthorizedKeys: strings.TrimSpace(keys)})
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return errors.New("utilizatorul există deja")
	}
	return err
}

func sftpHash(pw string) (string, error) {
	if pw == "" {
		return "", nil
	}
	if len(pw) < 12 {
		return "", errors.New("parola SFTP trebuie să aibă cel puțin 12 caractere")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(b), err
}

// UpdateSFTPUser changes the password (when given) and the key list.
func (m *Manager) UpdateSFTPUser(siteID, id int64, password, keys string) error {
	users, err := m.Store.SFTPUsers(siteID)
	if err != nil {
		return err
	}
	for _, u := range users {
		if u.ID != id {
			continue
		}
		if password != "" {
			if u.PasswordHash, err = sftpHash(password); err != nil {
				return err
			}
		}
		if err := sftpd.ValidateKeys(keys); err != nil {
			return err
		}
		u.AuthorizedKeys = strings.TrimSpace(keys)
		if u.PasswordHash == "" && u.AuthorizedKeys == "" {
			return errors.New("contul trebuie să aibă o parolă sau o cheie")
		}
		return m.Store.UpdateSFTPUser(&u)
	}
	return store.ErrNotFound
}

// TempSFTPDurations are the lifetimes offered for temporary access.
var TempSFTPDurations = []struct {
	Key   string
	Name  string
	Value time.Duration
}{
	{"1h", "1 oră", time.Hour},
	{"4h", "4 ore", 4 * time.Hour},
	{"24h", "24 de ore", 24 * time.Hour},
	{"72h", "3 zile", 72 * time.Hour},
	{"168h", "7 zile", 168 * time.Hour},
}

// TempSFTP is a temporary account, with its generated password.
type TempSFTP struct {
	Username, Password string
	Expires            time.Time
}

// AddTempSFTP creates an SFTP account locked to the site that is removed
// automatically after ttl (one of TempSFTPDurations).
func (m *Manager) AddTempSFTP(siteID int64, ttl string) (*TempSFTP, error) {
	var d time.Duration
	for _, o := range TempSFTPDurations {
		if o.Key == ttl {
			d = o.Value
		}
	}
	if d == 0 {
		return nil, errors.New("durată invalidă")
	}
	if _, err := m.Store.Site(siteID); err != nil {
		return nil, err
	}
	t := &TempSFTP{Password: auth.RandomToken(15), Expires: time.Now().Add(d).Truncate(time.Second)}
	hash, err := sftpHash(t.Password)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 5; i++ {
		t.Username = "tmp-" + strings.ToLower(auth.RandomToken(4))
		t.Username = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
				return r
			}
			return 'x'
		}, t.Username)
		err = m.Store.CreateSFTPUser(&store.SFTPUser{SiteID: siteID, Username: t.Username, PasswordHash: hash, Expires: t.Expires})
		if err == nil {
			return t, nil
		}
		if !strings.Contains(err.Error(), "UNIQUE") {
			return nil, err
		}
	}
	return nil, err
}
