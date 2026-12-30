package store

import (
	"errors"
	"time"
)

// Channel is where one panel user receives notifications: one row per user
// and kind (email, telegram, slack, discord).
type Channel struct {
	UserID int64
	Kind   string
	// Config is the connected destination (JSON of notify.Config). Empty: not
	// connected; for e-mail, the address of the account applies.
	Config  string
	Enabled bool
	// Pending is a new destination, used only after its test code is typed in.
	Pending   string
	CodeExp   time.Time
	LastOK    time.Time
	LastError string
}

// maxCodeTries is how many wrong codes a test message allows.
const maxCodeTries = 5

var (
	ErrCodeExpired = errors.New("codul a expirat sau au fost prea multe încercări, trimite alt test")
	ErrCodeWrong   = errors.New("codul nu e corect, verifică mesajul de test")
)

func (s *Store) UserChannels(userID int64) (map[string]Channel, error) {
	rows, err := s.db.Query(`SELECT kind, config, enabled, pending, code_exp, last_ok, last_error FROM user_channels WHERE user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Channel{}
	for rows.Next() {
		c := Channel{UserID: userID}
		var exp, ok int64
		if err := rows.Scan(&c.Kind, &c.Config, &c.Enabled, &c.Pending, &exp, &ok, &c.LastError); err != nil {
			return nil, err
		}
		c.CodeExp = time.Unix(exp, 0)
		if ok > 0 {
			c.LastOK = time.Unix(ok, 0)
		}
		out[c.Kind] = c
	}
	return out, rows.Err()
}

// SetChannelPending records a destination whose test message was sent. The
// connected one, if any, stays in use until the code is confirmed.
func (s *Store) SetChannelPending(userID int64, kind, config, codeHash string, exp time.Time) error {
	_, err := s.db.Exec(`INSERT INTO user_channels(user_id, kind, pending, code, code_exp) VALUES(?,?,?,?,?)
		ON CONFLICT(user_id, kind) DO UPDATE SET pending=excluded.pending, code=excluded.code, code_exp=excluded.code_exp, tries=0`,
		userID, kind, config, codeHash, exp.Unix())
	return err
}

// ConfirmChannel connects the pending destination if the code is right.
func (s *Store) ConfirmChannel(userID int64, kind, codeHash string, now time.Time) error {
	// Count the try first, so parallel guesses can't get past the limit.
	if err := affected(s.db.Exec(`UPDATE user_channels SET tries=tries+1 WHERE user_id=? AND kind=? AND code<>'' AND code_exp>? AND tries<?`,
		userID, kind, now.Unix(), maxCodeTries)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrCodeExpired
		}
		return err
	}
	err := affected(s.db.Exec(`UPDATE user_channels SET config=pending, enabled=1, pending='', code='', code_exp=0, tries=0, last_ok=?, last_error=''
		WHERE user_id=? AND kind=? AND code=?`, now.Unix(), userID, kind, codeHash))
	if errors.Is(err, ErrNotFound) {
		return ErrCodeWrong
	}
	return err
}

func (s *Store) CancelChannelPending(userID int64, kind string) error {
	_, err := s.db.Exec(`UPDATE user_channels SET pending='', code='', code_exp=0, tries=0 WHERE user_id=? AND kind=?`, userID, kind)
	return err
}

func (s *Store) SetChannelEnabled(userID int64, kind string, on bool) error {
	_, err := s.db.Exec(`INSERT INTO user_channels(user_id, kind, enabled) VALUES(?,?,?)
		ON CONFLICT(user_id, kind) DO UPDATE SET enabled=excluded.enabled`, userID, kind, on)
	return err
}

func (s *Store) DeleteChannel(userID int64, kind string) error {
	_, err := s.db.Exec(`DELETE FROM user_channels WHERE user_id=? AND kind=?`, userID, kind)
	return err
}

// ChannelResult records the outcome of a delivery ("" = delivered), unless
// the destination was changed meanwhile.
func (s *Store) ChannelResult(userID int64, kind, config, failure string, now time.Time) error {
	q, args := `UPDATE user_channels SET last_ok=?, last_error=''`, []any{now.Unix()}
	if failure != "" {
		q, args = `UPDATE user_channels SET last_error=?`, []any{failure}
	}
	_, err := s.db.Exec(q+` WHERE user_id=? AND kind=? AND config=?`, append(args, userID, kind, config)...)
	return err
}
