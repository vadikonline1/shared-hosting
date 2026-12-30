package web

import (
	"fmt"
	"log"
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
	ips, _ := s.Store.TrustedIPs(0)
	s.render(w, r, "firewall", "Firewall", map[string]any{
		"Trusted": ips,
		"Base":    base, "BaseErr": baseErr, "Rules": rules, "MyIP": clientIP(r),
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
	if s.stepNeeded(r) {
		back(w, r, accessURL+"#pas", errStep, "")
		return
	}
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
	return SyncFirewall(s.Store, s.FirewallBase, s.FirewallRules, s.FirewallTrigger)
}

// SyncFirewallRules writes the stored rules, and those for the confirmed
// addresses, to path (used at start-up too). basePath has the port numbers.
func SyncFirewallRules(st *store.Store, basePath, path string) error {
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
	ips, err := st.TrustedIPs(0)
	if err != nil {
		return err
	}
	// The other rules don't depend on the base: an unreadable one must not
	// stop them.
	base, err := firewall.LoadBase(basePath)
	if err != nil {
		log.Printf("firewall: adresele confirmate nu sunt deschise: %v", err)
		ips = nil
	}
	have := map[firewall.Rule]bool{}
	for _, r := range rules {
		have[r] = true
	}
	for _, r := range trustedRules(base, ips) {
		// Root refuses a longer file as a whole.
		if !have[r] && len(rules) < firewall.MaxRules {
			have[r] = true
			rules = append(rules, r)
		}
	}
	// Blocked addresses have their own table (package shield).
	return firewall.WriteRules(path, rules)
}

// trustedRules opens SSH (administrators) and SFTP for confirmed addresses.
func trustedRules(base firewall.Base, ips []store.TrustedIP) []firewall.Rule {
	var out []firewall.Rule
	for _, t := range ips {
		if p, err := netip.ParsePrefix(t.CIDR); err != nil || p.Addr().IsLoopback() {
			continue // always open
		}
		ports := []int{base.SFTPPort}
		if t.Role == store.RoleAdmin {
			ports = append(ports, base.SSHPort)
		}
		for _, p := range ports {
			if p > 0 {
				out = append(out, firewall.Rule{Port: p, Proto: "tcp", Source: t.CIDR})
			}
		}
	}
	return out
}

// SyncFirewall writes the rules and asks root to apply them.
func SyncFirewall(st *store.Store, basePath, rulesPath, trigger string) error {
	if rulesPath == "" {
		return nil
	}
	if err := SyncFirewallRules(st, basePath, rulesPath); err != nil {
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
