package sites

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// WPAccess is who reaches WordPress's login and administration on a domain.
// The web server checks it, before PHP. What the attack protection blocked
// stays blocked, also when it is on this list.
type WPAccess struct {
	Only   bool      `json:"only"` // only List; otherwise everyone
	XMLRPC bool      `json:"xmlrpc"`
	List   []WPGuest `json:"list,omitempty"`
}

// WPGuest is an address or a network that may come in.
type WPGuest struct {
	CIDR string `json:"cidr"`
	Note string `json:"note,omitempty"`
}

const wpMaxGuests = 200

func wpAccessKey(id int64, host string) string { return fmt.Sprintf("wpaccess:%d:%s", id, host) }

// WPAccess returns a domain's choice.
func (m *Manager) WPAccess(siteID int64, host string) WPAccess {
	var a WPAccess
	_ = json.Unmarshal([]byte(m.Store.Setting(wpAccessKey(siteID, host))), &a)
	return a
}

// Has reports whether an address may come in.
func (a WPAccess) Has(ip string) bool {
	if !a.Only {
		return true
	}
	x, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(a.List, func(g WPGuest) bool {
		p, err := netip.ParsePrefix(g.CIDR)
		return err == nil && p.Contains(x.Unmap())
	})
}

// wpAllow is the list as the web server takes it (nil = everyone). The server
// itself stays allowed: the panel checks the pages through it.
func (m *Manager) wpAllow(siteID int64, host string) (allow []string, xmlrpc bool) {
	a := m.WPAccess(siteID, host)
	if !a.Only {
		return nil, false
	}
	allow = []string{"127.0.0.1", "::1"}
	for _, g := range a.List {
		if p, err := netip.ParsePrefix(g.CIDR); err == nil {
			if p.IsSingleIP() {
				allow = append(allow, p.Addr().String())
			} else {
				allow = append(allow, p.Masked().String())
			}
		}
	}
	return allow, a.XMLRPC
}

// parseGuest accepts an address or a network.
func parseGuest(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && !a.IsUnspecified() {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return p, errors.New("adresă invalidă: scrie un IP (203.0.113.7) sau o rețea (203.0.113.0/24)")
	}
	if p.Bits() < 8 {
		return p, errors.New("rețeaua e prea mare: ar deschide accesul aproape oricui")
	}
	return p.Masked(), nil
}

func (m *Manager) changeWPAccess(siteID int64, host string, f func(*WPAccess) error) error {
	site, err := m.Store.Site(siteID)
	if err != nil {
		return err
	}
	if site.Kind != "php" || !slices.ContainsFunc(m.Hosts(site), func(h HostInfo) bool { return h.Host == host }) {
		return errors.New("alege un domeniu PHP al site-ului")
	}
	m.wpMu.Lock()
	defer m.wpMu.Unlock()
	old := m.WPAccess(siteID, host)
	a := old
	a.List = slices.Clone(old.List)
	if err := f(&a); err != nil {
		return err
	}
	if a.Only && len(a.List) == 0 {
		return errors.New("adaugă întâi cel puțin o adresă IP; fără niciuna, nimeni nu ar mai putea intra")
	}
	save := func(a WPAccess) error {
		b, _ := json.Marshal(a)
		return m.Store.SetSetting(wpAccessKey(siteID, host), string(b))
	}
	if err := save(a); err != nil {
		return err
	}
	if !a.Only && !old.Only {
		return nil // the web server does not use the list yet
	}
	if err := m.Apply(); err != nil {
		return errors.Join(err, save(old))
	}
	return nil
}

// SetWPAccess lets in everyone or only the list.
func (m *Manager) SetWPAccess(siteID int64, host string, only, xmlrpc bool) error {
	return m.changeWPAccess(siteID, host, func(a *WPAccess) error {
		a.Only, a.XMLRPC = only, xmlrpc
		return nil
	})
}

// AddWPGuest puts an address on a domain's list.
func (m *Manager) AddWPGuest(siteID int64, host, addr, note string) error {
	p, err := parseGuest(addr)
	if err != nil {
		return err
	}
	note = cut(strings.Join(strings.Fields(note), " "), 80)
	return m.changeWPAccess(siteID, host, func(a *WPAccess) error {
		if i := slices.IndexFunc(a.List, func(g WPGuest) bool { return g.CIDR == p.String() }); i >= 0 {
			a.List[i].Note = note
			return nil
		}
		if len(a.List) >= wpMaxGuests {
			return fmt.Errorf("cel mult %d adrese: folosește o rețea, de exemplu 203.0.113.0/24", wpMaxGuests)
		}
		a.List = append(a.List, WPGuest{CIDR: p.String(), Note: note})
		return nil
	})
}

// DropWPGuest takes an address off a domain's list.
func (m *Manager) DropWPGuest(siteID int64, host, cidr string) error {
	return m.changeWPAccess(siteID, host, func(a *WPAccess) error {
		n := len(a.List)
		a.List = slices.DeleteFunc(a.List, func(g WPGuest) bool { return g.CIDR == cidr })
		if len(a.List) == n {
			return errors.New("adresa nu mai e în listă")
		}
		if a.Only && len(a.List) == 0 {
			return errors.New("e ultima adresă din listă: alege întâi „Toată lumea”")
		}
		return nil
	})
}
