package shield

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"text/template"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/firewall"
)

// Kernel is the root half: it keeps nftables' table inet hpanel_shield in
// line with the panel's file. The file is only data: every address is
// parsed again here and nothing else from it reaches nft.
type Kernel struct {
	Paths Paths
	// BasePath and RulesPath are the firewall's files (the open ports).
	BasePath, RulesPath string
	Gid                 int // group of the state file
	// Nft runs a script and returns its output (JSON for "list ...").
	Nft func(script string) ([]byte, error)

	state     State
	structure string           // everything but bans and lists, as loaded
	bans      map[string]int64 // as loaded
	lists     string
	last      map[string]int64 // counters at the last read
	caught    map[Caught]time.Time
	sigs      string
	retryAt   time.Time
	written   time.Time
	hitsAt    time.Time
}

const (
	table       = "inet hpanel_shield"
	maxBans     = 100000
	maxDesired  = 32 << 20
	caughtFor   = 10 * time.Minute
	pollEvery   = 300 * time.Millisecond
	readEvery   = 5 * time.Second
	hitsEvery   = time.Minute
	stateMaxAge = time.Minute
)

func runNft(script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	if strings.HasPrefix(script, "list ") {
		// With -j a file would have to be JSON too; arguments may not.
		cmd = exec.CommandContext(ctx, "nft", "-j", script)
	}
	cmd.Stdin = strings.NewReader(script)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("nft: %v: %s", err, msg)
	}
	return out.Bytes(), nil
}

// readOwn reads a file from the panel's directory without following links.
func readOwn(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxDesired {
		return nil, errors.New("fișier refuzat")
	}
	return io.ReadAll(io.LimitReader(f, maxDesired))
}

func signature(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		if fi, err := os.Lstat(p); err == nil {
			fmt.Fprintf(&b, "%d.%d;", fi.ModTime().UnixNano(), fi.Size())
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				fmt.Fprintf(&b, "%d;", st.Ino)
			}
		} else {
			b.WriteString("-;")
		}
	}
	return b.String()
}

// Run applies changes as they come, until ctx ends. The table stays in the
// kernel when the daemon stops, so an update leaves no gap.
func (k *Kernel) Run(ctx context.Context) {
	k.state.Since = time.Now()
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	var read time.Time
	for {
		now := time.Now()
		k.Tick(now, now.Sub(read) >= readEvery)
		if now.Sub(read) >= readEvery {
			read = now
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick does one round: apply the files if they changed and, when read is
// set, collect what the kernel saw.
func (k *Kernel) Tick(now time.Time, read bool) {
	if k.Nft == nil {
		k.Nft = runNft
	}
	if k.caught == nil {
		k.caught = map[Caught]time.Time{}
	}
	sig := signature(k.Paths.Desired, k.Paths.ListsFile, k.BasePath, k.RulesPath)
	if sig != k.sigs && now.After(k.retryAt) {
		k.apply(now, sig)
	}
	if read {
		k.collect(now)
	}
}

func (k *Kernel) apply(now time.Time, sig string) {
	err := k.load(now)
	msg := ""
	if err != nil {
		msg = clip(err.Error())
		if msg != k.state.Error {
			log.Printf("shield: %s", msg)
		}
		k.retryAt = now.Add(10 * time.Second)
	} else {
		k.sigs = sig
	}
	if msg != k.state.Error || err == nil {
		k.state.Error = msg
		k.write(now)
	}
}

// parsed is the validated form of the panel's file.
type parsed struct {
	on, monitor bool
	allow, nets []netip.Prefix
	bans        map[string]int64 // address (v6: network address of the /64)
	flood, scan int
	ports       []int
	lists       string
}

func (k *Kernel) parse(now time.Time) (*parsed, error) {
	raw, err := readOwn(k.Paths.Desired)
	if errors.Is(err, os.ErrNotExist) {
		return &parsed{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("fișierul de blocări nu poate fi citit: %v", err)
	}
	var d Desired
	if json.Unmarshal(raw, &d) != nil {
		return nil, errors.New("fișierul de blocări nu e JSON valid")
	}
	p := &parsed{on: d.Enabled, monitor: d.Monitor, bans: map[string]int64{}, lists: d.Lists}
	if !p.on {
		return p, nil
	}
	p.allow = append(p.allow, mustPrefixes("127.0.0.0/8", "::1/128")...)
	for _, s := range d.Allow {
		if q, err := ParsePrefix(s); err == nil && q.Bits() > 0 {
			p.allow = append(p.allow, q)
		}
	}
	p.allow = Merge(p.allow)
	for _, s := range d.Nets {
		if q, err := ParsePrefix(s); err == nil && q.Bits() > 0 {
			p.nets = append(p.nets, q)
		}
	}
	p.nets = Merge(p.nets)
	for _, b := range d.Bans {
		a, err := netip.ParseAddr(b.IP)
		if err != nil || a.Zone() != "" || b.Until != 0 && b.Until <= now.Unix() {
			continue
		}
		if len(p.bans) >= maxBans {
			break
		}
		p.bans[Key(a).Addr().String()] = b.Until
	}
	clamp := func(n int) int { return min(max(n, 0), 100000) }
	p.flood, p.scan = clamp(d.Flood), clamp(d.Scan)
	if p.scan > 0 {
		base, err := firewall.LoadBase(k.BasePath)
		if err != nil {
			return nil, err
		}
		rules, err := firewall.LoadRules(k.RulesPath)
		if err != nil {
			return nil, err
		}
		// SSH and SFTP are open to some addresses only; trying them from
		// elsewhere (an administrator on the road) is not a scan.
		tcp, _ := firewall.Ports(base, rules)
		for _, q := range append(tcp, base.SSHPort, base.SFTPPort) {
			if q > 0 {
				p.ports = append(p.ports, q)
			}
		}
		slices.Sort(p.ports)
		p.ports = slices.Compact(p.ports)
	}
	return p, nil
}

func split(l []netip.Prefix) (v4, v6 string) {
	var a, b []string
	for _, p := range l {
		if p.Addr().Is4() {
			a = append(a, p.String())
		} else {
			b = append(b, p.String())
		}
	}
	return strings.Join(a, ", "), strings.Join(b, ", ")
}

var shieldTpl = template.Must(template.New("shield").Parse(`table inet hpanel_shield
delete table inet hpanel_shield
table inet hpanel_shield {
  counter c_ban { }
  counter c_list { }
  counter c_scan { }
  counter c_flood { }
  set allow4 { type ipv4_addr; flags interval; auto-merge; {{with .Allow4}}elements = { {{.}} }; {{end}}}
  set allow6 { type ipv6_addr; flags interval; auto-merge; {{with .Allow6}}elements = { {{.}} }; {{end}}}
  set net4 { type ipv4_addr; flags interval; auto-merge; {{with .Net4}}elements = { {{.}} }; {{end}}}
  set net6 { type ipv6_addr; flags interval; auto-merge; {{with .Net6}}elements = { {{.}} }; {{end}}}
  set list4 { type ipv4_addr; flags interval; auto-merge; }
  set list6 { type ipv6_addr; flags interval; auto-merge; }
  set ban4 { type ipv4_addr; flags timeout; size 131072; counter; }
  set ban6 { type ipv6_addr; flags timeout; size 131072; counter; }
  set scan4 { type ipv4_addr; flags dynamic,timeout; timeout 10m; size 65536; }
  set scan6 { type ipv6_addr; flags dynamic,timeout; timeout 10m; size 65536; }
  set flood4 { type ipv4_addr; flags dynamic,timeout; timeout 10m; size 65536; }
  set flood6 { type ipv6_addr; flags dynamic,timeout; timeout 10m; size 65536; }
  set mscan4 { type ipv4_addr; flags dynamic,timeout; timeout 2m; size 65536; }
  set mscan6 { type ipv6_addr; flags dynamic,timeout; timeout 2m; size 65536; }
  set mflood4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65536; }
  set mflood6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65536; }
{{- if .Ports}}
  set open { type inet_service; elements = { {{.Ports}} }; }
{{- end}}
{{- if .Scan}}
  chain probe {
    meta nfproto ipv4 add @mscan4 { ip saddr limit rate over {{.Scan}}/minute burst 5 packets } add @scan4 { ip saddr }
    meta nfproto ipv6 add @mscan6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over {{.Scan}}/minute burst 5 packets } add @scan6 { ip6 saddr & ffff:ffff:ffff:ffff:: }
  }
{{- end}}
  chain input {
    type filter hook input priority -10; policy accept;
    iif "lo" accept
    ct direction reply accept
    ip saddr @allow4 accept
    ip6 saddr @allow6 accept
    ip saddr @ban4 counter name c_ban drop
    ip6 saddr & ffff:ffff:ffff:ffff:: @ban6 counter name c_ban drop
    ip saddr @net4 counter name c_ban drop
    ip6 saddr @net6 counter name c_ban drop
    ct state new ip saddr @list4 counter name c_list drop
    ct state new ip6 saddr @list6 counter name c_list drop
{{- if not .Monitor}}
    ip saddr @scan4 counter name c_scan drop
    ip6 saddr & ffff:ffff:ffff:ffff:: @scan6 counter name c_scan drop
    ip saddr @flood4 counter name c_flood drop
    ip6 saddr & ffff:ffff:ffff:ffff:: @flood6 counter name c_flood drop
{{- end}}
{{- if .Scan}}
    tcp flags & (fin|syn|rst|ack) == syn ct state new tcp dport != @open jump probe
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 jump probe
    tcp flags & (fin|psh|urg) == (fin|psh|urg) jump probe
{{- end}}
{{- if .Flood}}
    ct state new meta l4proto { tcp, udp } th dport { 80, 443 } add @mflood4 { ip saddr limit rate over {{.Flood}}/second burst {{.Burst}} packets } add @flood4 { ip saddr }
    ct state new meta l4proto { tcp, udp } th dport { 80, 443 } add @mflood6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over {{.Flood}}/second burst {{.Burst}} packets } add @flood6 { ip6 saddr & ffff:ffff:ffff:ffff:: }
{{- end}}
  }
}
`))

func (p *parsed) render() (string, error) {
	data := map[string]any{"Monitor": p.monitor, "Scan": p.scan, "Flood": p.flood, "Burst": max(100, p.flood*4)}
	data["Allow4"], data["Allow6"] = split(p.allow)
	data["Net4"], data["Net6"] = split(p.nets)
	ports := make([]string, len(p.ports))
	for i, v := range p.ports {
		ports[i] = fmt.Sprint(v)
	}
	data["Ports"] = strings.Join(ports, ", ")
	var b bytes.Buffer
	err := shieldTpl.Execute(&b, data)
	return b.String(), err
}

const chunk = 2000 // elements per nft command

// addBans writes the commands that add bans, split by family.
func addBans(b *strings.Builder, bans map[string]int64, now time.Time) {
	var v4, v6 []string
	for ip, until := range bans {
		e := ip
		if until != 0 {
			e += fmt.Sprintf(" timeout %ds", max(1, until-now.Unix()))
		}
		if strings.Contains(ip, ":") {
			v6 = append(v6, e)
		} else {
			v4 = append(v4, e)
		}
	}
	writeElements(b, "add", "ban4", v4)
	writeElements(b, "add", "ban6", v6)
}

func writeElements(b *strings.Builder, op, set string, elems []string) {
	slices.Sort(elems)
	for c := range slices.Chunk(elems, chunk) {
		fmt.Fprintf(b, "%s element %s %s { %s }\n", op, table, set, strings.Join(c, ", "))
	}
}

func (k *Kernel) listScript(b *strings.Builder, p *parsed) (int, error) {
	if p.lists == "" {
		return 0, nil
	}
	raw, err := readOwn(k.Paths.ListsFile)
	if err != nil {
		return 0, fmt.Errorf("lista publică nu poate fi citită: %v", err)
	}
	l := Merge(ParseList(bytes.NewReader(raw)))
	var v4, v6 []string
	for _, q := range l {
		if q.Addr().Is4() {
			v4 = append(v4, q.String())
		} else {
			v6 = append(v6, q.String())
		}
	}
	writeElements(b, "add", "list4", v4)
	writeElements(b, "add", "list6", v6)
	return len(l), nil
}

// load brings the kernel in line with the files. Only what changed is
// touched: a new ban is one element, not a new ruleset.
func (k *Kernel) load(now time.Time) error {
	p, err := k.parse(now)
	if err != nil {
		return err
	}
	if !p.on {
		if _, err := k.Nft("table " + table + "\ndelete table " + table + "\n"); err != nil {
			return err
		}
		k.structure, k.bans, k.lists, k.last = "", nil, "", nil
		k.state.On, k.state.Lists, k.state.Hits, k.state.Caught = false, 0, nil, nil
		clear(k.caught)
		return nil
	}
	structure, err := p.render()
	if err != nil {
		return err
	}
	if k.structure == structure {
		if err := k.update(p, now); err == nil {
			return nil
		}
		// An element that expired meanwhile, or a table someone deleted:
		// start over with a full load.
	}
	var b strings.Builder
	b.WriteString(structure)
	addBans(&b, p.bans, now)
	n, err := k.listScript(&b, p)
	if err != nil {
		return err
	}
	k.structure = ""
	if _, err := k.Nft(b.String()); err != nil {
		return err
	}
	k.structure, k.bans, k.lists, k.last = structure, p.bans, p.lists, nil
	k.state.On, k.state.Lists = true, n
	return nil
}

func (k *Kernel) update(p *parsed, now time.Time) error {
	var b strings.Builder
	var del4, del6 []string
	add := map[string]int64{}
	for ip, until := range k.bans {
		if u, ok := p.bans[ip]; ok && u == until {
			continue
		}
		if until != 0 && until <= now.Unix()+1 {
			continue // expired by itself
		}
		if strings.Contains(ip, ":") {
			del6 = append(del6, ip)
		} else {
			del4 = append(del4, ip)
		}
	}
	for ip, until := range p.bans {
		if old, ok := k.bans[ip]; !ok || old != until {
			add[ip] = until
		}
	}
	writeElements(&b, "delete", "ban4", del4)
	writeElements(&b, "delete", "ban6", del6)
	addBans(&b, add, now)
	n := k.state.Lists
	if p.lists != k.lists {
		fmt.Fprintf(&b, "flush set %s list4\nflush set %s list6\n", table, table)
		var err error
		if n, err = k.listScript(&b, p); err != nil {
			return err
		}
	}
	// An address the administrator unblocked must not stay in the sets
	// the kernel filled itself.
	if len(del4)+len(del6) > 0 {
		for _, s := range []string{"scan4", "scan6", "flood4", "flood6"} {
			fmt.Fprintf(&b, "flush set %s %s\n", table, s)
		}
		clear(k.caught)
	}
	if b.Len() > 0 {
		if _, err := k.Nft(b.String()); err != nil {
			return err
		}
	}
	k.bans, k.lists, k.state.Lists = p.bans, p.lists, n
	return nil
}

// nftOut is the part of nft's JSON the daemon needs.
type nftOut struct {
	Nftables []struct {
		Counter *struct {
			Name    string `json:"name"`
			Packets int64  `json:"packets"`
		} `json:"counter"`
		Set *struct {
			Name string            `json:"name"`
			Elem []json.RawMessage `json:"elem"`
		} `json:"set"`
	} `json:"nftables"`
}

type nftElem struct {
	Elem struct {
		Val     json.RawMessage `json:"val"`
		Counter struct {
			Packets int64 `json:"packets"`
		} `json:"counter"`
	} `json:"elem"`
}

func elem(raw json.RawMessage) (ip string, packets int64) {
	if json.Unmarshal(raw, &ip) == nil {
		return ip, 0
	}
	var e nftElem
	if json.Unmarshal(raw, &e) != nil || json.Unmarshal(e.Elem.Val, &ip) != nil {
		return "", 0
	}
	return ip, e.Elem.Counter.Packets
}

// dbKey turns an address in a kernel set into the panel's form.
func dbKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return keyString(Key(a))
}

func (k *Kernel) collect(now time.Time) {
	if k.structure == "" {
		k.maybeWrite(now)
		return
	}
	// One nft run each: several listings in one run make nft 1.0 fail, because
	// it caches the chains without the sets that they name.
	scripts := []string{"list counters table " + table}
	for _, s := range []string{"scan4", "scan6", "flood4", "flood6"} {
		scripts = append(scripts, "list set "+table+" "+s)
	}
	hits := now.Sub(k.hitsAt) >= hitsEvery
	if hits {
		k.hitsAt = now
		scripts = append(scripts, "list set "+table+" ban4", "list set "+table+" ban6")
	}
	var out []byte
	for _, s := range scripts {
		o, err := k.Nft(s)
		if err != nil {
			if strings.Contains(err.Error(), "No such file") {
				// The table is gone ("nft flush ruleset", firewalld
				// restarted): load everything again on the next round.
				log.Printf("shield: tabelul lipsește, îl încarc din nou")
				k.structure, k.sigs = "", ""
			} else {
				log.Printf("shield: nu pot citi tabelul: %v", err)
			}
			return
		}
		out = append(append(out, o...), '\n')
	}
	if k.state.Dropped == nil {
		k.state.Dropped = map[string]int64{}
	}
	if k.last == nil {
		k.last = map[string]int64{}
	}
	if hits {
		k.state.Hits = map[string]int64{}
	}
	fresh := false
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var o nftOut
		if dec.Decode(&o) != nil {
			break
		}
		for _, x := range o.Nftables {
			if c := x.Counter; c != nil {
				key := strings.TrimPrefix(c.Name, "c_")
				if d := c.Packets - k.last[key]; d > 0 {
					k.state.Dropped[key] += d
				}
				k.last[key] = c.Packets
			}
			if x.Set == nil {
				continue
			}
			rule := ""
			switch strings.TrimRight(x.Set.Name, "46") {
			case "scan":
				rule = "port_scan"
			case "flood":
				rule = "conn_flood"
			}
			for _, raw := range x.Set.Elem {
				ip, n := elem(raw)
				key := dbKey(ip)
				if key == "" {
					continue
				}
				if rule == "" {
					if n > 0 {
						k.state.Hits[key] = n
					}
					continue
				}
				c := Caught{IP: key, Rule: rule}
				if _, ok := k.caught[c]; !ok {
					fresh = true
					k.caught[c] = now
				}
			}
		}
	}
	k.state.Caught = nil
	for c, at := range k.caught {
		if now.Sub(at) > caughtFor {
			delete(k.caught, c)
			continue
		}
		c.At = at.Unix()
		k.state.Caught = append(k.state.Caught, c)
	}
	slices.SortFunc(k.state.Caught, func(a, b Caught) int { return int(a.At - b.At) })
	if fresh || hits {
		k.write(now)
	}
	k.maybeWrite(now)
}

func (k *Kernel) maybeWrite(now time.Time) {
	if now.Sub(k.written) >= stateMaxAge {
		k.write(now)
	}
}

// write saves the report in root's own directory, readable by the panel.
func (k *Kernel) write(now time.Time) {
	k.written = now
	k.state.At = now
	b, err := json.Marshal(k.state)
	if err != nil {
		return
	}
	tmp := k.Paths.State + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		log.Printf("shield: %v", err)
		return
	}
	_, err = f.Write(b)
	if k.Gid >= 0 {
		_ = f.Chown(0, k.Gid)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, k.Paths.State)
	}
	if err != nil {
		log.Printf("shield: %v", err)
	}
}
