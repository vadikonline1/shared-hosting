package sites

import (
	"os"
	"strings"
	"testing"
)

func TestWelcomePage(t *testing.T) {
	p := welcomePage("apc.aalto.md")
	for _, want := range []string{"<h1>apc.aalto.md</h1>", "Felicitări! apc.aalto.md", "82vw / (12 *"} {
		if !strings.Contains(p, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(p, "{{") {
		t.Error("placeholder left in the page")
	}
	if strings.Contains(p, "public_html") {
		t.Error("visitors must not see where the files are kept")
	}
	if strings.Contains(p, "<script") {
		t.Error("the animation must be HTML and CSS only")
	}
	if strings.Contains(p, "://") {
		t.Error("the page must not load anything from other sites")
	}
	if out := os.Getenv("WELCOME_OUT"); out != "" {
		os.WriteFile(out+"/a.html", []byte(p), 0o644)
		long := "magazin-online-de-piese-auto.transporturi-chisinau.example.md"
		os.WriteFile(out+"/b.html", []byte(welcomePage(long)), 0o644)
	}
}
