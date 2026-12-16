package sites

import "testing"

func TestSPF(t *testing.T) {
	incs, err := ParseSPFIncludes("include:_spf.google.com, sendgrid.net\nsendgrid.net SPF.Protection.Outlook.com.")
	if err != nil {
		t.Fatal(err)
	}
	if len(incs) != 3 || incs[0] != "_spf.google.com" || incs[2] != "spf.protection.outlook.com" {
		t.Fatalf("%v", incs)
	}
	got := BuildSPF("mail.x.ro", "1.2.3.4", incs)
	want := "v=spf1 mx a:mail.x.ro ip4:1.2.3.4 include:_spf.google.com include:sendgrid.net include:spf.protection.outlook.com ~all"
	if got != want {
		t.Fatalf("%s", got)
	}
	if n := SPFLookups(incs); n != 9 {
		t.Fatalf("lookups %d", n)
	}
	// The full set the user asked for fits exactly in the limit.
	if n := SPFLookups(append(incs, "servers.mcsv.net")); n != 10 {
		t.Fatalf("lookups %d", n)
	}
	if SPFLookups(append(incs, "servers.mcsv.net", "x.example.com")) <= SPFMaxLookups {
		t.Fatal("expected over limit")
	}
	for _, bad := range []string{"a b;c", "1.2.3.4", "x.ro\" ~all", "-all"} {
		if _, err := ParseSPFIncludes(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if got := BuildSPF("m.x", "", nil); got != "v=spf1 mx a:m.x ~all" {
		t.Fatal(got)
	}
}
