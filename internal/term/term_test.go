package term

import (
	"bytes"
	"strings"
	"testing"
)

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	WriteFrame(&b, FrameData, []byte("ls\n"))
	WriteFrame(&b, FrameResize, ResizePayload(120, 40))
	typ, p, err := ReadFrame(&b)
	if err != nil || typ != FrameData || string(p) != "ls\n" {
		t.Fatalf("%d %q %v", typ, p, err)
	}
	typ, p, err = ReadFrame(&b)
	if err != nil || typ != FrameResize || !bytes.Equal(p, []byte{0, 120, 0, 40}) {
		t.Fatalf("%d %v %v", typ, p, err)
	}
	if err := WriteFrame(&b, FrameData, make([]byte, maxFrame+1)); err == nil {
		t.Fatal("oversized frame written")
	}
	b.Reset()
	b.Write([]byte{0, 0xff, 0xff, 0xff, 0xff})
	if _, _, err := ReadFrame(&b); err == nil {
		t.Fatal("oversized frame read")
	}
}

func TestSiteUserForRefuses(t *testing.T) {
	for _, req := range []Request{
		{Domain: "../etc", Slug: "x"},
		{Domain: "a.ro", Slug: "../root"},
		{Domain: "", Slug: "a_ro"},
	} {
		if _, err := SiteUserFor("/home", req); err == nil {
			t.Fatalf("accepted %+v", req)
		}
	}
	// A site user that doesn't exist.
	if _, err := SiteUserFor("/home", Request{Domain: "nosuch.ro", Slug: "nosuch_ro"}); err == nil || !strings.Contains(err.Error(), "nu există") {
		t.Fatalf("missing user: %v", err)
	}
}
