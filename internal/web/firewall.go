package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/firewall"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

func (s *Server) firewallPage(w http.ResponseWriter, r *http.Request) {
	if s.FirewallRules == "" {
		http.NotFound(w, r)
		return
	}
	base, berr := firewall.LoadBase(s.FirewallBase)
	rules, err := s.Store.FirewallRules()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	baseErr := ""
	if berr != nil {
		baseErr = berr.Error()
	}
	bans, _ := s.Store.IPBans(time.Now())
	s.render(w, r, "firewall", "Firewall", map[string]any{
		"Bans": bans,
		"Base": base, "BaseErr": baseErr, "Rules": rules, "MyIP": clientIP(r),
		"Status":    firewall.ReadStatus(s.FirewallStatus),
		"PublicTCP": joinInts(base.PublicTCP), "PublicUDP": joinInts(base.PublicUDP),
	}, "", "")
}

func joinInts(p []int) string {
	out := make([]string, len(p))
	for i, v := range p {
		out[i] = strconv.Itoa(v)
	}
	return strings.Join(out, ", ")
}

func (s *Server) firewallAdd(w http.ResponseWriter, r *http.Request) {
	err := s.addFirewallRule(r)
	if err == nil {
		err = s.syncFirewall()
	}
	back(w, r, "/firewall", err, "Regula a fost adăugată și se aplică în câteva secunde")
}

func (s *Server) addFirewallRule(r *http.Request) error {
	base, err := firewall.LoadBase(s.FirewallBase)
	if err != nil {
		return err
	}
	rule := firewall.Rule{Proto: "tcp", Source: r.FormValue("source")}
	switch svc := r.FormValue("service"); svc {
	case "ssh":
		rule.Port = base.SSHPort
	case "sftp":
		rule.Port = base.SFTPPort
	case "custom":
		rule.Port, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
		rule.Proto = r.FormValue("proto")
	default:
		return fmt.Errorf("serviciu necunoscut")
	}
	if err := rule.Validate(); err != nil {
		return err
	}
	if rule.Source == "" && r.FormValue("everyone") != "1" {
		return fmt.Errorf("completează IP-ul (sau bifează „oricine” ca să deschizi portul pentru toată lumea)")
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if len(note) > 100 {
		note = note[:100]
	}
	return s.Store.AddFirewallRule(store.FirewallRule{Port: rule.Port, Proto: rule.Proto, Source: rule.Source, Note: note})
}

func (s *Server) firewallDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	err := s.Store.DeleteFirewallRule(id)
	if err == nil {
		err = s.syncFirewall()
	}
	back(w, r, "/firewall", err, "Regula a fost ștearsă")
}

// syncFirewall writes the rules file and asks root to apply it.
func (s *Server) syncFirewall() error {
	if err := SyncFirewallRules(s.Store, s.FirewallRules); err != nil {
		return err
	}
	if s.FirewallTrigger == "" {
		return nil
	}
	return os.WriteFile(s.FirewallTrigger, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o640)
}

// SyncFirewallRules writes the stored rules to path (used at start-up too).
func SyncFirewallRules(st *store.Store, path string) error {
	list, err := st.FirewallRules()
	if err != nil {
		return err
	}
	rules := make([]firewall.Rule, 0, len(list))
	now := time.Now()
	for _, r := range list {
		if !r.Expires.IsZero() && !r.Expires.After(now) {
			continue
		}
		rules = append(rules, firewall.Rule{Port: r.Port, Proto: r.Proto, Source: r.Source})
	}
	// Local DNS (BIND) answers everyone while it serves zones.
	if st.LocalDNSCount() > 0 {
		rules = append(rules, firewall.Rule{Port: 53, Proto: "udp"}, firewall.Rule{Port: 53, Proto: "tcp"})
	}
	// Permanently banned addresses (brute force, see package guard).
	bans, err := st.IPBans(time.Now())
	if err != nil {
		return err
	}
	for _, b := range bans {
		if b.Permanent() {
			rules = append(rules, firewall.Rule{Source: b.IP, Drop: true})
		}
	}
	return firewall.WriteRules(path, rules)
}

// SyncFirewall writes the rules and asks root to apply them (also used by
// the login guard after a permanent ban).
func SyncFirewall(st *store.Store, rulesPath, trigger string) error {
	if rulesPath == "" {
		return nil
	}
	if err := SyncFirewallRules(st, rulesPath); err != nil {
		return err
	}
	if trigger == "" {
		return nil
	}
	return os.WriteFile(trigger, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o640)
}

// FirewallAllows reports whether ip is in a firewall rule restricted to
// specific sources (the admins' addresses): those are never banned.
func FirewallAllows(st *store.Store, ip netip.Addr) bool {
	list, err := st.FirewallRules()
	if err != nil {
		return false
	}
	for _, r := range list {
		// Temporary rules (given to others for a while) are no exemption.
		if r.Source == "" || !r.Expires.IsZero() {
			continue
		}
		if p, err := netip.ParsePrefix(r.Source); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) unbanIP(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.FormValue("ip"))
	a, err := netip.ParseAddr(ip)
	if err == nil {
		err = s.Store.UnbanIP(a.String())
	}
	if err == nil && s.FirewallRules != "" {
		err = s.syncFirewall()
	}
	back(w, r, "/firewall#bans", err, "IP deblocat: "+ip)
}
