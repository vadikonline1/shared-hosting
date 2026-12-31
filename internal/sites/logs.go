package sites

import (
	"context"
	"errors"
	"log"
	"slices"
	"strconv"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/sitelogs"
)

const (
	SettingLogMB   = "logs_max_mb"
	SettingLogDays = "logs_keep_days"
	settingLogDay  = "logs_rotated_day"

	// logsMaxTotal limits the archives of one site: a flood of requests must
	// not fill the disk.
	logsMaxTotal = 500 << 20
)

// LogMBs and LogDays are the choices for the rotation of the sites' logs.
var (
	LogMBs  = []int{5, 10, 20, 50, 100}
	LogDays = []int{7, 14, 30, 60, 90}
)

// LogPolicy is the size in MB above which a log is rotated, and how many days
// the archives stay. All logs are also rotated once a day.
func (m *Manager) LogPolicy() (mb, days int) {
	mb, days = 10, 30
	if n, err := strconv.Atoi(m.Store.Setting(SettingLogMB)); err == nil && slices.Contains(LogMBs, n) {
		mb = n
	}
	if n, err := strconv.Atoi(m.Store.Setting(SettingLogDays)); err == nil && slices.Contains(LogDays, n) {
		days = n
	}
	return mb, days
}

// SetLogPolicy saves the choice and gives it to the web server.
func (m *Manager) SetLogPolicy(mb, days int) error {
	if !slices.Contains(LogMBs, mb) || !slices.Contains(LogDays, days) {
		return errors.New("alege mărimea și zilele din listă")
	}
	if err := m.Store.SetSetting(SettingLogMB, strconv.Itoa(mb)); err != nil {
		return err
	}
	if err := m.Store.SetSetting(SettingLogDays, strconv.Itoa(days)); err != nil {
		return err
	}
	return m.Apply()
}

// LogsLoop rotates the sites' logs: daily, and above the chosen size.
func (m *Manager) LogsLoop(ctx context.Context) {
	for {
		m.RotateLogs(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
	}
}

// RotateLogs does one round, one site after another.
func (m *Manager) RotateLogs(ctx context.Context, now time.Time) {
	today, last := now.Format("2006-01-02"), m.Store.Setting(settingLogDay)
	daily := last != "" && last != today
	if last != today {
		if err := m.Store.SetSetting(settingLogDay, today); err != nil {
			log.Printf("loguri: %v", err)
			return // else they would be rotated on every round
		}
	}
	list, err := m.Store.Sites()
	if err != nil {
		log.Printf("loguri: %v", err)
		return
	}
	mb, days := m.LogPolicy()
	p := sitelogs.Policy{MaxSize: int64(mb) << 20, Keep: time.Duration(days) * 24 * time.Hour, MaxTotal: logsMaxTotal}
	for _, s := range list {
		if ctx.Err() != nil {
			return
		}
		d, err := sitelogs.Open(m.OLS.SiteRoot(s.Domain))
		if err != nil {
			continue // no logs yet
		}
		if err := d.Rotate(p, daily, now); err != nil {
			log.Printf("%s: rotirea logurilor: %v", s.Domain, err)
		}
		d.Close()
	}
}
