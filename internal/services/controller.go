package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

// Controller is the panel side: it submits requests and keeps the services
// that only some kinds of sites need running exactly when such sites exist.
type Controller struct {
	Spool      string // requests directory (watched by hpanel-services.path)
	ResultPath string // results written by root
	Systemctl  string // "systemctl"
	// Auto reports whether unused services are stopped automatically.
	Auto func() bool
	// Needed reports which needs ("apps", "mail") have sites now.
	Needed func() map[string]bool
	// Log receives what the automatic mode did (audit, notifications).
	Log func(msg string)
}

func (c *Controller) systemctl() string {
	if c.Systemctl == "" {
		return "systemctl"
	}
	return c.Systemctl
}

// States reads the installed services.
func (c *Controller) States(ctx context.Context) ([]State, error) {
	return States(ctx, c.systemctl())
}

// Do asks root to start, stop or restart a unit.
func (c *Controller) Do(unit, action string) error {
	return Submit(c.Spool, Request{Unit: unit, Action: action})
}

// MailQueue asks root to deliver or remove held messages (outmail.Queue.Ask).
func (c *Controller) MailQueue(action string, ids []string) error {
	for len(ids) > 0 {
		n := min(len(ids), MaxMsgs)
		if err := Submit(c.Spool, Request{Unit: EximQueue, Action: action, Msgs: ids[:n]}); err != nil {
			return err
		}
		ids = ids[n:]
	}
	return nil
}

// Results are the latest actions done by root, newest first.
func (c *Controller) Results() []Result { return Results(c.ResultPath) }

// Ensure starts the installed services a need depends on and waits until
// they run. Used before deploying an app or enabling mail.
func (c *Controller) Ensure(ctx context.Context, need string, wait time.Duration) error {
	if c == nil {
		return nil
	}
	states, err := c.States(ctx)
	if err != nil {
		return nil // no systemd (development): nothing to manage
	}
	var pending []string
	for _, s := range states {
		if s.Need == need && !s.Running() {
			if err := Submit(c.Spool, Request{Unit: s.Unit, Action: "start", Auto: true}); err != nil {
				return err
			}
			pending = append(pending, s.Unit)
			c.log(fmt.Sprintf("pornit automat %s (necesar pentru site-uri)", s.Name))
		}
	}
	deadline := time.Now().Add(wait)
	for len(pending) > 0 {
		if time.Now().After(deadline) {
			return fmt.Errorf("serviciile %v nu au pornit la timp", pending)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		states, _ = c.States(ctx)
		up := map[string]bool{}
		for _, s := range states {
			if s.Active == "active" {
				up[s.Unit] = true
			}
		}
		var still []string
		for _, u := range pending {
			if !up[u] {
				still = append(still, u)
			}
		}
		pending = still
	}
	return nil
}

func (c *Controller) log(msg string) {
	if c.Log != nil {
		c.Log(msg)
	}
	log.Print("servicii: " + msg)
}

// Reconcile stops the services no site needs and starts those needed
// again. Without the automatic mode it does nothing.
func (c *Controller) Reconcile(ctx context.Context) error {
	if c.Auto == nil || !c.Auto() || c.Needed == nil {
		return nil
	}
	states, err := c.States(ctx)
	if err != nil {
		return err
	}
	need := c.Needed()
	var errs []error
	for _, s := range states {
		if s.Need == "" {
			continue
		}
		switch want := need[s.Need]; {
		case want && !s.Running():
			errs = append(errs, Submit(c.Spool, Request{Unit: s.Unit, Action: "start", Auto: true}))
			c.log(fmt.Sprintf("pornit automat %s (există site-uri care îl folosesc)", s.Name))
		case !want && (s.Running() || s.Enabled == "enabled"):
			// Also when it crashed: still enabled, it would try again at
			// every boot and be reported as down.
			errs = append(errs, Submit(c.Spool, Request{Unit: s.Unit, Action: "stop", Auto: true}))
			c.log(fmt.Sprintf("oprit automat %s (niciun site nu îl folosește)", s.Name))
		}
	}
	return errors.Join(errs...)
}

// DropUnneeded removes from states (unit -> ActiveState) the services that
// do not run and that no site needs now: nobody misses them, so the monitor
// must not report them. Running ones stay.
func DropUnneeded(states map[string]string, need map[string]bool) map[string]string {
	for unit, active := range states {
		s, ok := Lookup(unit)
		if ok && s.Need != "" && !need[s.Need] && !(State{Active: active}).Running() {
			delete(states, unit)
		}
	}
	return states
}

// Loop reconciles every interval until ctx ends.
func (c *Controller) Loop(ctx context.Context, interval time.Duration) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := c.Reconcile(ctx); err != nil {
			log.Printf("servicii: %v", err)
		}
		t.Reset(interval)
	}
}
