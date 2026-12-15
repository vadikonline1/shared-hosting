package web

import (
	"fmt"
	"net/http"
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
	s.render(w, r, "firewall", "Firewall", map[string]any{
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
	for _, r := range list {
		rules = append(rules, firewall.Rule{Port: r.Port, Proto: r.Proto, Source: r.Source})
	}
	return firewall.WriteRules(path, rules)
}
