package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/shield"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// banView is a ban as the page shows it.
type banView struct {
	store.IPBan
	Hits int64 // packets dropped during this ban
}

type ruleView struct {
	shield.RuleDef
	Set   shield.RuleSet
	Count int // bans in the last 24 hours
}

type listView struct {
	Key, Name, Desc, Site string
	On                    bool
	Status                shield.ListStatus
}

func (s *Server) shieldPage(w http.ResponseWriter, r *http.Request) {
	if s.Shield == nil {
		http.NotFound(w, r)
		return
	}
	now := time.Now()
	set := s.Shield.Settings()
	state := shield.ReadState(s.Shield.Paths.State)
	bans, err := s.Store.IPBans(now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	permanent := 0
	views := make([]banView, 0, len(bans))
	for _, b := range bans {
		if b.Permanent() {
			permanent++
		}
		views = append(views, banView{IPBan: b, Hits: state.Hits[b.IP]})
	}
	const shown = 500
	more := 0
	if len(views) > shown {
		more = len(views) - shown
		views = views[:shown]
	}
	counts, _ := s.Store.ShieldCounts(now.Add(-24 * time.Hour))
	day := 0
	for _, n := range counts {
		day += n
	}
	var rules []ruleView
	for _, d := range shield.Rules {
		rules = append(rules, ruleView{RuleDef: d, Set: set.Rules[d.Key], Count: counts[d.Key]})
	}
	st := s.Shield.ListStatuses()
	var lists []listView
	for _, l := range shield.Lists {
		lists = append(lists, listView{l.Key, l.Name, l.Desc, l.Site, set.Lists[l.Key], st[l.Key]})
	}
	var custom []listView
	for _, u := range set.Custom {
		custom = append(custom, listView{Name: u, On: true, Status: st[shield.CustomKey(u)]})
	}
	allows, _ := s.Store.Allows(now)
	fwRules, _ := s.Store.FirewallRules()
	var fwAllow []store.FirewallRule
	seen := map[string]bool{}
	for _, f := range fwRules {
		if f.Source != "" && f.Expires.IsZero() && !seen[f.Source] {
			seen[f.Source] = true
			fwAllow = append(fwAllow, f)
		}
	}
	search := strings.TrimSpace(r.URL.Query().Get("ip"))
	if p, err := shield.ParsePrefix(search); err == nil {
		search = p.String()
		if p.IsSingleIP() {
			search = p.Addr().String()
			if p.Addr().Is6() {
				search = shield.Key(p.Addr()).String()
			}
		}
	} else {
		search = ""
	}
	events, _ := s.Store.ShieldEvents(search, 200)
	recent, _ := s.Store.ShieldEvents("", 5000)
	var dropped int64
	for _, n := range state.Dropped {
		dropped += n
	}
	data := map[string]any{
		"Set": set, "Bans": views, "More": more, "Total": len(bans), "Permanent": permanent, "Day": day,
		"Rules": rules, "Lists": lists, "Custom": strings.Join(set.Custom, "\n"), "CustomLists": custom,
		"CF": st["cloudflare"], "Allows": allows, "FWAllow": fwAllow, "Events": events, "Search": search,
		"Top": shield.Top(recent, 5), "State": state, "Dropped": dropped,
		"Alive": now.Sub(state.At) < 3*time.Minute, "MyIP": clientIP(r),
		"Steps": stepNames(set), "BotKinds": botKinds(s.Sites.BotDefault()), "BotSums": s.botSums(""),
	}
	s.wafData(nil, data)
	s.render(w, r, "shield", "Protecție", data, "", "")
}

func stepNames(set shield.Settings) []string {
	var out []string
	for i := range set.Steps {
		out = append(out, shield.Span(set.Step(i+1)))
	}
	return append(out, "permanent")
}

func (s *Server) shieldOp(w http.ResponseWriter, r *http.Request) {
	if s.Shield == nil {
		http.NotFound(w, r)
		return
	}
	e := s.Shield
	to, msg := "/shield", ""
	var err error
	ip := strings.TrimSpace(r.FormValue("ip"))
	switch r.PathValue("op") {
	case "mode":
		set := e.Settings()
		set.Mode = r.FormValue("mode")
		err = e.SaveSettings(set)
		msg = map[string]string{shield.ModeBlock: "Protecția blochează atacurile", shield.ModeMonitor: "Protecția doar înregistrează, fără să blocheze", shield.ModeOff: "Protecția e oprită"}[e.Settings().Mode]
	case "block":
		var p netip.Prefix
		var mins int
		if p, err = shield.ParsePrefix(ip); err == nil {
			mins, err = strconv.Atoi(r.FormValue("minutes"))
			if err != nil || mins < 0 || mins > 525600 {
				err = fmt.Errorf("durată invalidă")
			}
		}
		if own, e2 := netip.ParseAddr(clientIP(r)); err == nil && e2 == nil && p.Contains(own.Unmap()) {
			err = fmt.Errorf("adresa conține IP-ul tău (%s)", own)
		}
		if err == nil {
			err = e.Block(p, time.Duration(mins)*time.Minute, r.FormValue("note"))
		}
		msg = "Blocat: " + ip
	case "unblock":
		err = e.Unblock(ip)
		msg = "Deblocat: " + ip
	case "unblock-all":
		var n int64
		n, err = e.UnblockAll()
		msg = fmt.Sprintf("Toate blocările au fost șterse (%d)", n)
	case "allow":
		to = "/shield#allow"
		var p netip.Prefix
		if p, err = shield.ParsePrefix(ip); err == nil {
			err = e.Allow(p, r.FormValue("note"))
		}
		msg = "Pe lista albă: " + ip
	case "disallow":
		to = "/shield#allow"
		err = e.Disallow(ip)
		msg = "Scos de pe lista albă: " + ip
	case "rules":
		to = "/shield#rules"
		err = s.saveShieldRules(r)
		msg = "Regulile au fost salvate"
	case "bots":
		to = "/shield#bots"
		err = s.Sites.SetBotDefault(formBots(r))
		msg = "Alegerea a fost salvată pentru toate site-urile care nu au una proprie"
	case "waf":
		to = "/shield#waf"
		mode := r.FormValue("mode")
		err = s.Sites.SetWAFDefault(mode)
		msg = "Filtrul web " + wafModeName(mode) + " pe toate site-urile care nu au o alegere proprie"
	case "rules-reset":
		to = "/shield#rules"
		set, def := e.Settings(), shield.Defaults()
		set.Rules, set.Steps, set.Retry, set.Forget = def.Rules, def.Steps, def.Retry, def.Forget
		err = e.SaveSettings(set)
		msg = "Regulile au revenit la valorile inițiale"
	case "lists":
		to = "/shield#lists"
		err = s.saveShieldLists(r)
		msg = "Listele au fost salvate și se descarcă acum"
	case "refresh":
		to = "/shield#lists"
		e.RefreshLists()
		msg = "Listele se descarcă; reîncarcă pagina în câteva secunde"
	default:
		http.NotFound(w, r)
		return
	}
	back(w, r, to, err, msg)
}

func (s *Server) saveShieldRules(r *http.Request) error {
	set := s.Shield.Settings()
	num := func(name, what string, lo, hi int) (int, error) {
		n, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("%s: un număr între %d și %d", what, lo, hi)
		}
		return n, nil
	}
	for _, d := range shield.Rules {
		n, err := num("max_"+d.Key, d.Name, 1, 100000)
		if err != nil {
			return err
		}
		rs := shield.RuleSet{On: r.FormValue("on_"+d.Key) == "1", Max: n, Window: d.Window}
		if !d.Kernel {
			if rs.Window, err = num("win_"+d.Key, d.Name+" (secunde)", 10, 86400); err != nil {
				return err
			}
		}
		set.Rules[d.Key] = rs
	}
	for i := range set.Steps {
		n, err := num(fmt.Sprintf("step%d", i), fmt.Sprintf("Treapta %d (minute)", i+1), 1, 525600)
		if err != nil {
			return err
		}
		if i > 0 && n < set.Steps[i-1] {
			return fmt.Errorf("fiecare treaptă trebuie să fie cel puțin cât cea dinainte")
		}
		set.Steps[i] = n
	}
	var err error
	if set.Retry, err = num("retry", "Încercări în timpul blocării", 0, 100000); err != nil {
		return err
	}
	if set.Forget, err = num("forget", "Zile până la uitare", 1, 3650); err != nil {
		return err
	}
	set.HideFiles = r.FormValue("hide_files") == "1"
	set.Notify = r.FormValue("notify") == "1"
	return s.Shield.SaveSettings(set)
}

func (s *Server) saveShieldLists(r *http.Request) error {
	set := s.Shield.Settings()
	for _, l := range shield.Lists {
		set.Lists[l.Key] = r.FormValue("list_"+l.Key) == "1"
	}
	set.Custom = nil
	for _, u := range strings.Fields(r.FormValue("custom")) {
		if err := shield.ValidListURL(u); err != nil {
			return err
		}
		if len(set.Custom) == 5 {
			return fmt.Errorf("cel mult 5 liste proprii")
		}
		set.Custom = append(set.Custom, u)
	}
	if err := s.Shield.SaveSettings(set); err != nil {
		return err
	}
	s.Shield.RefreshLists()
	return nil
}
