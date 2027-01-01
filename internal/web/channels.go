package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/auth"
	"github.com/vadikonline1/shared-hosting/internal/notify"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Notification channels of the logged-in user ("Contul meu" → Notificări).
// A channel is connected only with the code from a test message, so an alert
// can't go to a destination its owner does not read.

var channelNames = map[string]string{
	notify.KindEmail: "E-mail", notify.KindTelegram: "Telegram", notify.KindSlack: "Slack", notify.KindDiscord: "Discord",
}

var channelIcons = map[string]string{
	notify.KindEmail: "mail", notify.KindTelegram: "send", notify.KindSlack: "hash", notify.KindDiscord: "message",
}

// channelForm is a refused form, shown again with what was typed.
type channelForm struct {
	Kind   string
	Config notify.Config
}

type channelView struct {
	Kind, Name, Icon string
	Connected        bool   // has a destination
	On               bool   // and receives messages
	Account          bool   // the destination is the account's address
	Server           bool   // the destination is the address given at installation
	Label            string // without secrets
	Pending          string // label of the destination waiting for its code
	LastOK           time.Time
	LastError        string
	Open             bool
	Form             notify.Config // no secrets, except a refused form's
	HasToken         bool
}

type channelsView struct {
	List   []channelView
	Active int
	// ServerMail is the installation address, for an admin who has another
	// one of their own; otherwise it is the E-mail channel itself.
	ServerMail   string
	ServerMailOn bool
}

func (s *Server) channelsView(u *store.User, form *channelForm) *channelsView {
	if s.Channels == nil {
		return nil
	}
	have, _ := s.Store.UserChannels(u.ID)
	v := &channelsView{}
	for _, kind := range notify.Kinds {
		c, found := have[kind]
		cv := channelView{Kind: kind, Name: channelNames[kind], Icon: channelIcons[kind], LastOK: c.LastOK, LastError: c.LastError}
		if cfg, ok := notify.ParseConfig(c.Config); ok {
			cv.Connected, cv.Label, cv.HasToken = true, cfg.Label(kind), cfg.Token != ""
			cv.Form = notify.Config{To: cfg.To, Chat: cfg.Chat, Topic: cfg.Topic}
		} else if kind == notify.KindEmail && !u.IsAdmin() && u.Email != "" {
			cv.Connected, cv.Account, cv.Label = true, true, u.Email
		} else if kind == notify.KindEmail {
			cv.Form.To = u.Email
			if s.Channels.ServerMail != "" {
				cv.Connected, cv.Server, cv.Label = true, true, s.Channels.ServerMail
			}
		}
		if cv.On = cv.Connected && (!found || c.Enabled); cv.Server {
			cv.On = s.Channels.ServerMailOn()
		}
		if p, ok := notify.ParseConfig(c.Pending); ok && timeNow().Before(c.CodeExp) {
			cv.Pending = p.Label(kind)
		}
		if form != nil && form.Kind == kind {
			cv.Form, cv.Open = form.Config, true
		}
		cv.Open = cv.Open || cv.Pending != "" || cv.On && cv.LastError != ""
		if cv.On {
			v.Active++
		}
		v.List = append(v.List, cv)
	}
	if own := ownEmail(have); u.IsAdmin() && own != "" && !s.Channels.IsServerMail(own) {
		v.ServerMail, v.ServerMailOn = s.Channels.ServerMail, s.Channels.ServerMailOn()
	}
	return v
}

// ownEmail is the address the user connected ("" = none).
func ownEmail(have map[string]store.Channel) string {
	c, _ := notify.ParseConfig(have[notify.KindEmail].Config)
	return c.To
}

// setServerMail turns the address given at installation on or off.
func (s *Server) setServerMail(on bool) (string, error) {
	v, msg := "off", s.Channels.ServerMail+" nu mai primește notificările"
	if on {
		v, msg = "", s.Channels.ServerMail+" primește din nou notificările"
	}
	err := s.Store.SetSetting(notify.SettingServerMail, v)
	if err == nil && on && !s.Channels.ServerMailOn() {
		err = errors.New("alt administrator a oprit e-mailurile la această adresă, din contul lui")
	}
	return msg, err
}

// hasChannel: the user receives notifications somewhere.
func (s *Server) hasChannel(u *store.User) bool {
	if s.Channels == nil {
		return u.Email != ""
	}
	list, err := s.Channels.Targets(*u)
	return err != nil || len(list) > 0
}

func (s *Server) channelOp(w http.ResponseWriter, r *http.Request) {
	u, kind, op := user(r), r.PathValue("kind"), r.PathValue("op")
	const page = "/account#notify"
	if s.Channels == nil {
		http.NotFound(w, r)
		return
	}
	if kind == "server" && u.IsAdmin() && (op == "on" || op == "off") {
		msg, err := s.setServerMail(op == "on")
		back(w, r, page, err, msg)
		return
	}
	if !slices.Contains(notify.Kinds, kind) {
		http.NotFound(w, r)
		return
	}
	name := channelNames[kind]
	have, err := s.Store.UserChannels(u.ID)
	if err != nil {
		back(w, r, page, err, "")
		return
	}
	var msg string
	own := ownEmail(have)
	// The e-mail of an admin without another address is the one given at
	// installation: both switches are one.
	isServer := kind == notify.KindEmail && u.IsAdmin() && s.Channels.ServerMail != "" && (own == "" || s.Channels.IsServerMail(own))
	switch op {
	case "test":
		c := notify.Config{To: r.FormValue("to"), Token: r.FormValue("token"), Chat: r.FormValue("chat"), Topic: r.FormValue("topic"), URL: r.FormValue("url")}
		if err := s.channelTest(r.Context(), u, kind, c); err != nil {
			// Shown at once, not after a redirect, to keep what was typed.
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnprocessableEntity)
			s.render(w, r, "account", "Contul meu", s.accountData(u, &channelForm{kind, c}), "", err.Error())
			return
		}
		msg = "Mesajul de test a plecat pe " + name + ". Scrie codul din el ca să conectezi canalul"
	case "confirm":
		code := strings.Join(strings.Fields(r.FormValue("code")), "")
		err, msg = s.Store.ConfirmChannel(u.ID, kind, auth.TokenHash(code), timeNow()), name+" e conectat: notificările vin și aici"
	case "cancel":
		err, msg = s.Store.CancelChannelPending(u.ID, kind), "Conectarea a fost anulată"
	case "on", "off":
		if msg = name + ": notificările sunt oprite"; op == "on" {
			msg = name + ": notificările sunt pornite"
		}
		if own != "" || !isServer {
			err = s.Store.SetChannelEnabled(u.ID, kind, op == "on")
		}
		if err == nil && isServer {
			msg, err = s.setServerMail(op == "on")
		}
	case "remove":
		err, msg = s.Store.DeleteChannel(u.ID, kind), name+" a fost deconectat"
		if kind == notify.KindEmail && !u.IsAdmin() && u.Email != "" {
			msg = "E-mailurile vin din nou la adresa contului, " + u.Email
		}
		if err == nil && isServer {
			msg, err = s.setServerMail(false)
		}
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, page, err, msg)
}

// channelTest sends a code to a new destination and keeps it as pending.
func (s *Server) channelTest(ctx context.Context, u *store.User, kind string, c notify.Config) error {
	have, err := s.Store.UserChannels(u.ID)
	if err != nil {
		return err
	}
	if kind == notify.KindTelegram && strings.TrimSpace(c.Token) == "" {
		old, _ := notify.ParseConfig(have[kind].Config)
		c.Token = old.Token // kept
	}
	if c, err = c.Clean(kind); err != nil {
		return err
	}
	if !s.Auth.AllowTest(u.ID) {
		return errors.New("prea multe mesaje de test, reîncearcă peste o oră")
	}
	code := auth.RandomDigits(6)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.Channels.Send(ctx, kind, c, "Cod de conectare: "+code, fmt.Sprintf(
		"Utilizatorul %s vrea să primească aici notificările panelului. Ca să confirme, scrie codul %s în panel → Contul meu → Notificări. E valabil %d minute.\n\nDacă nu ai cerut asta, ignoră mesajul: fără cod nu se trimite nimic.",
		u.Name, code, int(codeTTL.Minutes()))); err != nil {
		return fmt.Errorf("testul nu a reușit, canalul nu a fost conectat. %w", err)
	}
	return s.Store.SetChannelPending(u.ID, kind, c.String(), auth.TokenHash(code), timeNow().Add(codeTTL))
}
