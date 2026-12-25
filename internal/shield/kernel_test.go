package shield

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func newKernel(t *testing.T) (*Kernel, func(Desired)) {
	t.Helper()
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "run"), 0o700)
	k := &Kernel{Paths: NewPaths(d, d), BasePath: filepath.Join(d, "base.json"), RulesPath: filepath.Join(d, "rules.json"), Gid: -1}
	os.WriteFile(k.BasePath, []byte(`{"backend":"nftables","public_tcp":[80,443],"ssh_port":22,"sftp_port":2222}`), 0o600)
	return k, func(des Desired) {
		b, _ := json.Marshal(des)
		if err := writeAtomic(k.Paths.Desired, b); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKernelScripts(t *testing.T) {
	k, put := newKernel(t)
	var scripts []string
	k.Nft = func(s string) ([]byte, error) { scripts = append(scripts, s); return nil, nil }
	now := time.Now()
	last := func() string { return scripts[len(scripts)-1] }

	put(Desired{Enabled: true, Scan: 10, Flood: 60, Allow: []string{"198.51.100.0/24", "0.0.0.0/0", "x; flush ruleset"},
		Bans: []KBan{{IP: "203.0.113.5", Until: now.Add(time.Hour).Unix()}, {IP: "2001:db8::5"}, {IP: "1.1.1.1 } ; flush ruleset"}, {IP: "203.0.113.6", Until: now.Unix() - 5}},
		Nets: []string{"192.0.2.0/24"}})
	k.Tick(now, false)
	s := last()
	for _, w := range []string{"198.51.100.0/24", "203.0.113.5 timeout 3", "ban6 { 2001:db8:: }", "elements = { 192.0.2.0/24 }", "elements = { 22, 80, 443, 2222 }", "limit rate over 10/minute"} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q", w)
		}
	}
	for _, w := range []string{"flush ruleset", "0.0.0.0/0", "203.0.113.6"} {
		if strings.Contains(s, w) {
			t.Errorf("must not contain %q", w)
		}
	}
	// Nothing changed: nothing runs.
	n := len(scripts)
	k.Tick(now, false)
	if len(scripts) != n {
		t.Fatal("ran without a change")
	}
	// A new ban and a lifted one touch only those elements.
	put(Desired{Enabled: true, Scan: 10, Flood: 60, Allow: []string{"198.51.100.0/24"},
		Bans: []KBan{{IP: "2001:db8::5"}, {IP: "203.0.113.7"}}, Nets: []string{"192.0.2.0/24"}})
	k.Tick(now, false)
	if s := last(); strings.Contains(s, "delete table") || !strings.Contains(s, "delete element "+table+" ban4 { 203.0.113.5 }") || !strings.Contains(s, "add element "+table+" ban4 { 203.0.113.7 }") {
		t.Fatalf("%s", s)
	}
	put(Desired{})
	k.Tick(now, false)
	if s := last(); strings.Contains(s, "set ") {
		t.Fatalf("off: %s", s)
	}
	// A link planted by the panel user is not followed.
	os.Remove(k.Paths.Desired)
	os.Symlink("/etc/passwd", k.Paths.Desired)
	k.Tick(now, false)
	if st := ReadState(k.Paths.State); st.Error == "" {
		t.Fatal("symlink accepted")
	}
}

// TestKernelNft loads the real thing in a network namespace of its own
// (root with nft only).
func TestKernelNft(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	runtime.LockOSThread() // never unlocked: the thread dies with the test
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Skipf("network namespace: %v", err)
	}
	if out, err := exec.Command("nft", "list", "tables").CombinedOutput(); err != nil {
		t.Skipf("nft: %v %s", err, out)
	}
	k, put := newKernel(t)
	now := time.Now()
	list := func(what string) string {
		out, _ := exec.Command("nft", append([]string{"list"}, strings.Fields(what)...)...).CombinedOutput()
		return string(out)
	}
	des := Desired{Enabled: true, Scan: 10, Flood: 60, Allow: []string{"198.51.100.0/24", "2001:db8:f::/48"}, Nets: []string{"192.0.2.0/24", "2001:db8:e::/48"}}
	var lists strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&lists, "%d.%d.%d.0/24\n", 20+i/65536, i/256%256, i%256)
	}
	lists.WriteString("2001:db8:dead::/48\n")
	os.WriteFile(k.Paths.ListsFile, []byte(lists.String()), 0o600)
	des.Lists = "v1"
	for i := 0; i < 5000; i++ {
		des.Bans = append(des.Bans, KBan{IP: netip.AddrFrom4([4]byte{203, 0, byte(i / 256), byte(i)}).String(), Until: now.Add(time.Hour).Unix()})
	}
	des.Bans = append(des.Bans, KBan{IP: "2001:db8:1:2::9"})
	put(des)
	start := time.Now()
	k.Tick(now, true)
	if st := ReadState(k.Paths.State); st.Error != "" || !st.On || st.Lists == 0 {
		t.Fatalf("%+v", st)
	}
	t.Logf("full load: %v", time.Since(start))
	if s := list("set " + table + " ban6"); !strings.Contains(s, "2001:db8:1:2::") {
		t.Fatal(s)
	}
	// One more ban, one less.
	des.Bans = append(des.Bans[1:], KBan{IP: "9.9.9.9"})
	put(des)
	start = time.Now()
	k.Tick(now, false)
	t.Logf("one ban: %v", time.Since(start))
	s := list("set " + table + " ban4")
	if !strings.Contains(s, "9.9.9.9") || strings.Contains(s, "203.0.0.0 ") || !strings.Contains(s, "203.0.0.1 ") {
		t.Fatal("ban4 not updated")
	}
	// What the kernel caught is reported.
	if out, err := exec.Command("nft", "add element "+table+" scan4 { 203.0.200.1 }").CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	k.Tick(now, true)
	if st := ReadState(k.Paths.State); len(st.Caught) != 1 || st.Caught[0].Rule != "port_scan" || st.Caught[0].IP != "203.0.200.1" {
		t.Fatalf("%+v", st.Caught)
	}
	// Someone flushes the ruleset: it comes back by itself.
	exec.Command("nft", "flush", "ruleset").Run()
	k.Tick(now, true)
	k.Tick(now, true)
	if !strings.Contains(list("set "+table+" ban4"), "9.9.9.9") {
		t.Fatal("table not restored")
	}
	// Monitor mode and off.
	des.Monitor = true
	put(des)
	k.Tick(now, false)
	if strings.Contains(list("chain "+table+" input"), "@scan4 counter") {
		t.Fatal("monitor mode drops scans")
	}
	put(Desired{})
	k.Tick(now, false)
	if strings.Contains(list("tables"), "hpanel_shield") {
		t.Fatal("table left when off")
	}
}
