package sites

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/dbm"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

const settingDBToolKey = "dbtool_key"

// DBToolAccess prepares the account phpMyAdmin or pgAdmin uses for a
// database and returns its name and password. The password is derived from a
// key kept in the panel's own database, so it is not stored for each one.
func (m *Manager) DBToolAccess(ctx context.Context, d *store.Database) (user, password string, err error) {
	adm, err := m.dbAdmin(d)
	if err != nil {
		return "", "", err
	}
	t, ok := adm.(dbm.Tooler)
	if !ok {
		return "", "", errors.New("motorul bazei de date nu permite administrarea din browser")
	}
	if d.IsPostgres() && m.Services != nil {
		if err := m.Services.Ensure(ctx, "postgres", 60*time.Second); err != nil {
			return "", "", err
		}
	}
	key := m.Store.Setting(settingDBToolKey)
	if key == "" {
		key = auth.RandomToken(32)
		if err := m.Store.SetSetting(settingDBToolKey, key); err != nil {
			return "", "", err
		}
	}
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(d.Engine + "\x00" + d.Name))
	password = hex.EncodeToString(h.Sum(nil))
	if err := t.EnsureTool(ctx, d.Name, d.User, password); err != nil {
		return "", "", err
	}
	return dbm.ToolUser(d.Name), password, nil
}

// dropDatabase removes a database, its user and its tool account.
func dropDatabase(ctx context.Context, adm dbm.Admin, d *store.Database) error {
	if err := adm.Drop(ctx, d.Name, d.User); err != nil {
		return err
	}
	if t, ok := adm.(dbm.Tooler); ok {
		return t.DropTool(ctx, d.Name)
	}
	return nil
}
