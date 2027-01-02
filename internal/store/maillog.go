package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// OutMessage is a message in the journal of sent mail.
type OutMessage struct {
	ID        int64
	EximID    string
	At        time.Time
	SiteID    int64 // 0 = no site
	Domain    string
	Source    string // site | mailbox | local
	Key       string // sender_key
	Sender    string
	HFrom     string
	Subject   string
	Size      int64
	Script    string
	Cwd       string
	Score     *float64
	Trans     bool
	Hold      string
	NRcpt     int
	NSent     int
	NFailed   int
	Status    string
	FirstRcpt string
}

// OutRcpt is a recipient of a message and what happened there.
type OutRcpt struct {
	Addr, State, Detail string
	At                  time.Time
}

// Keys of the senders in the journal.
func SiteSender(id int64) string     { return fmt.Sprintf("site:%d", id) }
func BoxSender(addr string) string   { return "box:" + addr }
func LocalSender(name string) string { return "local:" + name }

// MailLogTx writes journal changes; see Store.MailLog.
type MailLogTx struct {
	tx  *sql.Tx
	now int64
}

// MailLog runs f in one transaction. The store has a single connection, so f
// must not call other Store methods.
func (s *Store) MailLog(f func(*MailLogTx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(&MailLogTx{tx: tx, now: time.Now().Unix()}); err != nil {
		return err
	}
	return tx.Commit()
}

func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func (t *MailLogTx) msgID(eximID string) (int64, bool, error) {
	var id int64
	err := t.tx.QueryRow(`SELECT id FROM out_messages WHERE exim_id=?`, eximID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// Setting saves a setting in the same transaction.
func (t *MailLogTx) Setting(key, value string) error {
	_, err := t.tx.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// Announce records what the ACL knows about a new message (site, script,
// score, hold). The sender comes later, with Accept.
func (t *MailLogTx) Announce(m OutMessage) error {
	status := "queued"
	if m.Hold != "" {
		status = "held"
	}
	_, err := t.tx.Exec(`INSERT INTO out_messages(exim_id, at, updated_at, site_id, hfrom, script, cwd, score, trans, hold, nrcpt, status)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(exim_id) DO NOTHING`,
		m.EximID, m.At.Unix(), t.now, nullID(m.SiteID), m.HFrom, m.Script, m.Cwd, m.Score, b2i(m.Trans), m.Hold, m.NRcpt, status)
	return err
}

// Announced returns the site of an announced message.
func (t *MailLogTx) Announced(eximID string) (siteID int64, hfrom string, ok bool, err error) {
	var id sql.NullInt64
	err = t.tx.QueryRow(`SELECT site_id, hfrom FROM out_messages WHERE exim_id=?`, eximID).Scan(&id, &hfrom)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	return id.Int64, hfrom, err == nil, err
}

// Forget drops an announced message that does not belong in the journal.
func (t *MailLogTx) Forget(eximID string) error {
	_, err := t.tx.Exec(`DELETE FROM out_messages WHERE exim_id=?`, eximID)
	return err
}

// Accept fills in the message from Exim's arrival line.
func (t *MailLogTx) Accept(m OutMessage, to []string) error {
	_, err := t.tx.Exec(`INSERT INTO out_messages(exim_id, at, updated_at, site_id, source, sender_key, sender, subject, size, nrcpt)
		VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(exim_id) DO UPDATE SET updated_at=excluded.updated_at, site_id=excluded.site_id,
		source=excluded.source, sender_key=excluded.sender_key, sender=excluded.sender, subject=excluded.subject, size=excluded.size,
		nrcpt=MAX(nrcpt, excluded.nrcpt)`,
		m.EximID, m.At.Unix(), t.now, nullID(m.SiteID), m.Source, m.Key, m.Sender, m.Subject, m.Size, len(to))
	if err != nil {
		return err
	}
	id, _, err := t.msgID(m.EximID)
	if err != nil {
		return err
	}
	for _, a := range to {
		if _, err := t.tx.Exec(`INSERT INTO out_rcpts(msg_id, addr, at) VALUES(?,?,?) ON CONFLICT DO NOTHING`, id, a, m.At.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// Delivery records what happened with a recipient. Messages that are not in
// the journal (incoming mail) are ignored.
func (t *MailLogTx) Delivery(eximID, addr, state, detail string, at time.Time) error {
	id, ok, err := t.msgID(eximID)
	if err != nil || !ok {
		return err
	}
	if _, err := t.tx.Exec(`INSERT INTO out_rcpts(msg_id, addr, state, detail, at) VALUES(?,?,?,?,?)
		ON CONFLICT(msg_id, addr) DO UPDATE SET state=excluded.state, detail=excluded.detail, at=excluded.at`,
		id, addr, state, detail, at.Unix()); err != nil {
		return err
	}
	return t.refresh(id)
}

// Finish closes a message: recipients still open were delivered (Exim
// completed it) or deleted with it.
func (t *MailLogTx) Finish(eximID string, removed bool, at time.Time) error {
	id, ok, err := t.msgID(eximID)
	if err != nil || !ok {
		return err
	}
	state := "sent"
	if removed {
		state = "deleted"
	}
	if _, err := t.tx.Exec(`UPDATE out_rcpts SET state=?, at=? WHERE msg_id=? AND state IN ('queued','deferred')`, state, at.Unix(), id); err != nil {
		return err
	}
	return t.refresh(id)
}

func (t *MailLogTx) refresh(id int64) error {
	_, err := t.tx.Exec(`UPDATE out_messages SET updated_at=?1, nsent=c.sent, nfailed=c.failed, status=CASE
		WHEN c.deleted>0 AND c.sent=0 THEN 'deleted'
		WHEN c.deferred>0 THEN 'deferred'
		WHEN c.queued>0 AND c.sent+c.failed=0 AND hold<>'' THEN 'held'
		WHEN c.queued>0 THEN 'queued'
		WHEN c.failed=0 THEN 'sent'
		WHEN c.sent=0 THEN 'failed'
		ELSE 'partial' END
		FROM (SELECT COALESCE(SUM(state='sent'),0) sent, COALESCE(SUM(state='failed'),0) failed, COALESCE(SUM(state='deferred'),0) deferred,
			COALESCE(SUM(state='queued'),0) queued, COALESCE(SUM(state='deleted'),0) deleted FROM out_rcpts WHERE msg_id=?2) c
		WHERE id=?2`, t.now, id)
	return err
}

// Refused counts a recipient refused because the mailbox is over its limit:
// one journal row per mailbox and hour.
func (t *MailLogTx) Refused(addr string, siteID int64, at time.Time) error {
	hour := at.Truncate(time.Hour).Unix()
	_, err := t.tx.Exec(`INSERT INTO out_messages(exim_id, at, updated_at, site_id, source, sender_key, sender, hfrom, nrcpt, hold, status)
		VALUES(?,?,?,?,'mailbox',?,?,?,1,'limita-casuta','limit')
		ON CONFLICT(exim_id) DO UPDATE SET nrcpt=nrcpt+1, updated_at=excluded.updated_at`,
		fmt.Sprintf("limit:%s:%d", addr, hour), at.Unix(), t.now, nullID(siteID), BoxSender(addr), addr, addr)
	return err
}

// HoldNoAuth is the hold of mail refused because it came without a login.
const HoldNoAuth = "fara-autentificare"

// RefusedNoAuth counts n recipients a site's code (or a Linux user, siteID 0)
// wanted to write to without a login: one row per sender and hour. first
// says that there was none in the 24 hours before.
func (t *MailLogTx) RefusedNoAuth(siteID int64, user string, n int, at time.Time) (first bool, err error) {
	key, source, from := LocalSender(user), "local", user
	if siteID != 0 {
		key, source, from = SiteSender(siteID), "site", ""
	}
	var seen int
	if err := t.tx.QueryRow(`SELECT COUNT(*) FROM out_messages WHERE sender_key=? AND hold=? AND updated_at>=?`,
		key, HoldNoAuth, t.now-86400).Scan(&seen); err != nil {
		return false, err
	}
	_, err = t.tx.Exec(`INSERT INTO out_messages(exim_id, at, updated_at, site_id, source, sender_key, sender, hfrom, nrcpt, hold, status)
		VALUES(?,?,?,?,?,?,?,?,?,?,'limit')
		ON CONFLICT(exim_id) DO UPDATE SET nrcpt=nrcpt+excluded.nrcpt, updated_at=excluded.updated_at`,
		fmt.Sprintf("noauth:%s:%d", key, at.Truncate(time.Hour).Unix()), at.Unix(), t.now, nullID(siteID), source, key, from, from, n, HoldNoAuth)
	return seen == 0, err
}

// MailFilter selects messages of the journal.
type MailFilter struct {
	SiteID int64  // 0 = all
	Key    string // one sender
	Status string // a status, "problems" or "spam"
	Search string
	Since  time.Time
	Limit  int
	Offset int
	// MinSpam is the score of Status "spam".
	MinSpam float64
}

func (f MailFilter) where() (string, []any) {
	w := []string{`m.source<>''`}
	var args []any
	add := func(cond string, a ...any) { w = append(w, cond); args = append(args, a...) }
	if f.SiteID != 0 {
		add(`m.site_id=?`, f.SiteID)
	}
	if f.Key != "" {
		add(`m.sender_key=?`, f.Key)
	}
	if !f.Since.IsZero() {
		add(`m.at>=?`, f.Since.Unix())
	}
	switch f.Status {
	case "":
	case "failed":
		add(`m.status IN ('failed','partial')`)
	case "spam":
		add(`m.score>=?`, f.MinSpam)
	default:
		add(`m.status=?`, f.Status)
	}
	if f.Search != "" {
		p := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Search) + "%"
		add(`(m.subject LIKE ? ESCAPE '\' OR m.sender LIKE ? ESCAPE '\' OR m.hfrom LIKE ? ESCAPE '\' OR m.script LIKE ? ESCAPE '\'
			OR EXISTS (SELECT 1 FROM out_rcpts r WHERE r.msg_id=m.id AND r.addr LIKE ? ESCAPE '\'))`, p, p, p, p, p)
	}
	return strings.Join(w, " AND "), args
}

const outMsgCols = `m.id, m.exim_id, m.at, COALESCE(m.site_id,0), COALESCE(s.domain,''), m.source, m.sender_key, m.sender, m.hfrom, m.subject,
	m.size, m.script, m.cwd, m.score, m.trans, m.hold, m.nrcpt, m.nsent, m.nfailed, m.status,
	COALESCE((SELECT addr FROM out_rcpts r WHERE r.msg_id=m.id LIMIT 1),'')`

func scanOutMessage(sc interface{ Scan(...any) error }) (OutMessage, error) {
	var m OutMessage
	var at int64
	err := sc.Scan(&m.ID, &m.EximID, &at, &m.SiteID, &m.Domain, &m.Source, &m.Key, &m.Sender, &m.HFrom, &m.Subject,
		&m.Size, &m.Script, &m.Cwd, &m.Score, &m.Trans, &m.Hold, &m.NRcpt, &m.NSent, &m.NFailed, &m.Status, &m.FirstRcpt)
	m.At = time.Unix(at, 0)
	return m, err
}

// OutMessages lists the journal, newest first.
func (s *Store) OutMessages(f MailFilter) ([]OutMessage, error) {
	w, args := f.where()
	rows, err := s.db.Query(`SELECT `+outMsgCols+` FROM out_messages m LEFT JOIN sites s ON s.id=m.site_id
		WHERE `+w+` ORDER BY m.at DESC, m.id DESC LIMIT ? OFFSET ?`, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutMessage
	for rows.Next() {
		m, err := scanOutMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// OutMessage returns one message with its recipients (at most 1000).
func (s *Store) OutMessage(id int64) (OutMessage, []OutRcpt, error) {
	m, err := scanOutMessage(s.db.QueryRow(`SELECT `+outMsgCols+` FROM out_messages m LEFT JOIN sites s ON s.id=m.site_id WHERE m.id=? AND m.source<>''`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return m, nil, ErrNotFound
	}
	if err != nil {
		return m, nil, err
	}
	rows, err := s.db.Query(`SELECT addr, state, detail, at FROM out_rcpts WHERE msg_id=? ORDER BY state='sent', addr LIMIT 1000`, id)
	if err != nil {
		return m, nil, err
	}
	defer rows.Close()
	var out []OutRcpt
	for rows.Next() {
		var r OutRcpt
		var at int64
		if err := rows.Scan(&r.Addr, &r.State, &r.Detail, &at); err != nil {
			return m, nil, err
		}
		r.At = time.Unix(at, 0)
		out = append(out, r)
	}
	return m, out, rows.Err()
}

// MailTotals sums up the messages selected by a filter.
type MailTotals struct {
	Messages, Rcpts, Sent, Failed, Held, Refused int
}

func (s *Store) MailTotals(f MailFilter) (t MailTotals, err error) {
	w, args := f.where()
	err = s.db.QueryRow(`SELECT COALESCE(SUM(m.status<>'limit'),0), COALESCE(SUM(CASE WHEN m.status<>'limit' THEN m.nrcpt END),0), COALESCE(SUM(m.nsent),0),
		COALESCE(SUM(m.nfailed),0), COALESCE(SUM(m.status='held'),0), COALESCE(SUM(CASE WHEN m.status='limit' THEN m.nrcpt END),0)
		FROM out_messages m WHERE `+w, args...).Scan(&t.Messages, &t.Rcpts, &t.Sent, &t.Failed, &t.Held, &t.Refused)
	return t, err
}

// MailSender is one line of the "who sends the most" list.
type MailSender struct {
	Key      string
	Domain   string
	SiteID   int64
	MaxScore *float64
	MailTotals
}

// Name is how a sender is shown.
func (m MailSender) Name() string { return SenderName(m.Key, m.Domain) }

// SenderName shows a sender key: the site's domain, the mailbox, or the
// Linux user / domain of mail that belongs to no site.
func SenderName(key, domain string) string {
	kind, name, _ := strings.Cut(key, ":")
	if kind == "site" && domain != "" {
		return domain
	}
	if kind == "local" {
		return name + " (server)"
	}
	return name
}

func (s *Store) MailSenders(f MailFilter) ([]MailSender, error) {
	w, args := f.where()
	rows, err := s.db.Query(`SELECT m.sender_key, COALESCE(MAX(s.domain),''), COALESCE(MAX(m.site_id),0), MAX(m.score),
		SUM(m.status<>'limit'), COALESCE(SUM(CASE WHEN m.status<>'limit' THEN m.nrcpt END),0) n, SUM(m.nsent), SUM(m.nfailed),
		SUM(m.status='held'), COALESCE(SUM(CASE WHEN m.status='limit' THEN m.nrcpt END),0)
		FROM out_messages m LEFT JOIN sites s ON s.id=m.site_id WHERE `+w+` GROUP BY m.sender_key ORDER BY n DESC, m.sender_key LIMIT ?`,
		append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MailSender
	for rows.Next() {
		var m MailSender
		if err := rows.Scan(&m.Key, &m.Domain, &m.SiteID, &m.MaxScore, &m.Messages, &m.Rcpts, &m.Sent, &m.Failed, &m.Held, &m.Refused); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MailActive lists the senders with journal changes since t.
func (s *Store) MailActive(t time.Time) (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT sender_key, COALESCE(MAX(site_id),0) FROM out_messages WHERE updated_at>=? AND sender_key<>'' GROUP BY sender_key`, t.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var k string
		var id int64
		if err := rows.Scan(&k, &id); err != nil {
			return nil, err
		}
		out[k] = id
	}
	return out, rows.Err()
}

// SentBy returns a sender's messages after t with their recipients (the
// newest 5000 messages).
func (s *Store) SentBy(key string, t time.Time) ([]OutMessage, map[int64][]OutRcpt, error) {
	list, err := s.OutMessages(MailFilter{Key: key, Since: t.Add(time.Second), Limit: 5000})
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.db.Query(`SELECT r.msg_id, r.addr, r.state, r.detail FROM out_messages m JOIN out_rcpts r ON r.msg_id=m.id
		WHERE m.sender_key=? AND m.at>? ORDER BY m.at DESC LIMIT 50000`, key, t.Unix())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	rcpts := map[int64][]OutRcpt{}
	for rows.Next() {
		var id int64
		var r OutRcpt
		if err := rows.Scan(&id, &r.Addr, &r.State, &r.Detail); err != nil {
			return nil, nil, err
		}
		rcpts[id] = append(rcpts[id], r)
	}
	return list, rcpts, rows.Err()
}

// MailHistory is a sender's first message in the journal after from, and the
// recipients between from and to.
func (s *Store) MailHistory(key string, from, to time.Time) (first time.Time, rcpts int, err error) {
	var at int64
	err = s.db.QueryRow(`SELECT COALESCE(MIN(at),0), COALESCE(SUM(nrcpt),0) FROM out_messages WHERE sender_key=? AND at>=? AND at<? AND status<>'limit'`,
		key, from.Unix(), to.Unix()).Scan(&at, &rcpts)
	if at > 0 {
		first = time.Unix(at, 0)
	}
	return first, rcpts, err
}

// PruneMailLog deletes messages older than t and keeps at most max.
func (s *Store) PruneMailLog(t time.Time, max int) error {
	_, err := s.db.Exec(`DELETE FROM out_messages WHERE at<? OR id <= (SELECT COALESCE(MAX(id),0)-? FROM out_messages)`, t.Unix(), max)
	if err == nil {
		_, err = s.db.Exec(`DELETE FROM mail_alerts WHERE closed_at>0 AND closed_at<?`, time.Now().AddDate(0, 0, -90).Unix())
	}
	return err
}

// MailAlert is a sender whose mail looks like spam.
type MailAlert struct {
	ID        int64
	Key       string
	SiteID    int64
	Domain    string
	Level     string
	Points    int
	Reasons   []string
	CreatedAt time.Time
	UpdatedAt time.Time
	ClosedAt  time.Time
	ClosedBy  string
}

func (a MailAlert) Name() string { return SenderName(a.Key, a.Domain) }
func (a MailAlert) Box() bool    { return strings.HasPrefix(a.Key, "box:") }

// MailAlerts lists the open alerts, or the last closed ones.
func (s *Store) MailAlerts(open bool, limit int) ([]MailAlert, error) {
	q := `a.closed_at=0 ORDER BY a.points DESC, a.id DESC`
	if !open {
		q = `a.closed_at>0 ORDER BY a.closed_at DESC, a.id DESC`
	}
	rows, err := s.db.Query(`SELECT a.id, a.sender_key, COALESCE(a.site_id,0), COALESCE(s.domain,''), a.level, a.points, a.reasons,
		a.created_at, a.updated_at, a.closed_at, a.closed_by FROM mail_alerts a LEFT JOIN sites s ON s.id=a.site_id WHERE `+q+` LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MailAlert
	for rows.Next() {
		var a MailAlert
		var reasons string
		var created, updated, closed int64
		if err := rows.Scan(&a.ID, &a.Key, &a.SiteID, &a.Domain, &a.Level, &a.Points, &reasons, &created, &updated, &closed, &a.ClosedBy); err != nil {
			return nil, err
		}
		a.Reasons = strings.Split(reasons, "\n")
		a.CreatedAt, a.UpdatedAt = time.Unix(created, 0), time.Unix(updated, 0)
		if closed > 0 {
			a.ClosedAt = time.Unix(closed, 0)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OpenMailAlerts counts the open alerts (sidebar badge).
func (s *Store) OpenMailAlerts() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM mail_alerts WHERE closed_at=0`).Scan(&n)
	return n
}

// SaveMailAlert opens an alert (ID 0) or updates an open one.
func (s *Store) SaveMailAlert(a MailAlert) error {
	now, reasons := time.Now().Unix(), strings.Join(a.Reasons, "\n")
	if a.ID == 0 {
		_, err := s.db.Exec(`INSERT INTO mail_alerts(sender_key, site_id, level, points, reasons, created_at, updated_at) VALUES(?,?,?,?,?,?,?)`,
			a.Key, nullID(a.SiteID), a.Level, a.Points, reasons, now, now)
		return err
	}
	_, err := s.db.Exec(`UPDATE mail_alerts SET level=?, points=?, reasons=?, updated_at=? WHERE id=? AND closed_at=0`, a.Level, a.Points, reasons, now, a.ID)
	return err
}

// CloseMailAlert closes an alert; by is "" when it closes by itself.
func (s *Store) CloseMailAlert(id int64, by string) error {
	res, err := s.db.Exec(`UPDATE mail_alerts SET closed_at=?, closed_by=? WHERE id=? AND closed_at=0`, time.Now().Unix(), by, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MailReviewed is when an admin last checked a sender: an alert closed by
// hand or a site released from quarantine. Older mail is not judged again.
func (s *Store) MailReviewed(key string, siteID int64) time.Time {
	var at int64
	_ = s.db.QueryRow(`SELECT MAX(COALESCE((SELECT MAX(closed_at) FROM mail_alerts WHERE sender_key=? AND closed_by<>''),0),
		COALESCE((SELECT MAX(released_at) FROM mail_quarantine WHERE site_id=? AND ?),0))`,
		key, siteID, strings.HasPrefix(key, "site:")).Scan(&at)
	return time.Unix(at, 0)
}
