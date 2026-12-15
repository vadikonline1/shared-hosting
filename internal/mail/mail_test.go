package mail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFiles(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "dkim"), 0o750)
	os.WriteFile(filepath.Join(dir, "dovecot-version"), []byte("2.3.21\n"), 0o640)
	d := &Dir{Path: dir, VmailDir: t.TempDir()}
	rec, err := d.GenerateDKIM("exemplu.ro")
	if err != nil || !strings.HasPrefix(rec, "v=DKIM1; k=rsa; p=MII") {
		t.Fatalf("dkim: %v %q", err, rec)
	}
	again, _ := d.GenerateDKIM("exemplu.ro")
	if again != rec {
		t.Fatal("GenerateDKIM must keep an existing key")
	}
	h, _ := HashPassword("parola-foarte-lunga")
	err = d.Write([]string{"exemplu.ro", "altul.ro"},
		[]Mailbox{{Address: "ana@exemplu.ro", Hash: h, QuotaMB: 500}, {Address: "ion@altul.ro", Hash: h}},
		[]Alias{{Address: "info@exemplu.ro", Dest: []string{"ana@exemplu.ro", "cineva@gmail.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, n)); return string(b) }
	if got := read("domains"); got != "altul.ro\nexemplu.ro\n" {
		t.Errorf("domains = %q", got)
	}
	if got := read("dkim_domains"); got != "exemplu.ro: exemplu.ro\n" {
		t.Errorf("dkim_domains = %q", got)
	}
	if got := read("mailboxes"); got != "ana@exemplu.ro:\nion@altul.ro:\n" {
		t.Errorf("mailboxes = %q", got)
	}
	if got := read("aliases"); got != "info@exemplu.ro: ana@exemplu.ro, cineva@gmail.com\n" {
		t.Errorf("aliases = %q", got)
	}
	if got := read("passwd"); !strings.Contains(got, "ana@exemplu.ro:"+h+"::::::userdb_quota_rule=*:storage=500M\n") || !strings.Contains(got, "ion@altul.ro:"+h+"::::::\n") {
		t.Errorf("passwd = %q", got)
	}
	fi, _ := os.Stat(filepath.Join(dir, "passwd"))
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("passwd mode %v", fi.Mode())
	}

	os.WriteFile(filepath.Join(dir, "dovecot-version"), []byte("2.4.2\n"), 0o640)
	d.Write([]string{"exemplu.ro"}, []Mailbox{{Address: "ana@exemplu.ro", Hash: h, QuotaMB: 500}}, nil)
	if got := read("passwd"); !strings.Contains(got, "userdb_quota_storage_size=500M") {
		t.Errorf("2.4 passwd = %q", got)
	}
}

func TestRejectsInjection(t *testing.T) {
	d := &Dir{Path: t.TempDir()}
	bad := [][]Alias{
		{{Address: "a@exemplu.ro", Dest: []string{"b@x.ro\nevil@x.ro"}}},
		{{Address: "a@exemplu.ro", Dest: []string{"|/bin/sh"}}},
		{{Address: "a@exemplu.ro", Dest: []string{"/etc/passwd"}}},
		{{Address: "a:b@exemplu.ro", Dest: []string{"b@x.ro"}}},
	}
	for _, a := range bad {
		if err := d.Write(nil, nil, a); err == nil {
			t.Errorf("accepted %q", a)
		}
	}
	if err := d.Write([]string{"../etc"}, nil, nil); err == nil {
		t.Error("accepted bad domain")
	}
	if err := d.Write(nil, []Mailbox{{Address: "a@x.ro", Hash: "plain"}}, nil); err == nil {
		t.Error("accepted non-crypt hash")
	}
	for _, l := range []string{"ana", "a.b", "a+b", "x1"} {
		if ValidLocal(l) != nil {
			t.Errorf("rejected %q", l)
		}
	}
	for _, l := range []string{"", ".a", "a.", "a..b", "A", "a b", "a/b", "a@b"} {
		if ValidLocal(l) == nil {
			t.Errorf("accepted %q", l)
		}
	}
}

func TestRemoveMailboxStaysInside(t *testing.T) {
	v := t.TempDir()
	d := &Dir{Path: t.TempDir(), VmailDir: v}
	os.MkdirAll(filepath.Join(v, "exemplu.ro", "ana", "Maildir"), 0o770)
	if err := d.RemoveMailbox("ana@exemplu.ro"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(v, "exemplu.ro", "ana")); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	if d.RemoveMailbox("../x@exemplu.ro") == nil || d.RemoveMailbox("x@..") == nil {
		t.Fatal("accepted traversal")
	}
}
