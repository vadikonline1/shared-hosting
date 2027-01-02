package sites

import "testing"

func TestSubIDs(t *testing.T) {
	list := "ubuntu:100000:65536\nhpapps:300000:65536\n\nbad\n"
	for id, want := range map[uint32]bool{0: false, 1000: false, 100001: false, 299999: false, 300000: true, 365535: true, 365536: false} {
		if inSubIDs(list, "hpapps", id) != want {
			t.Errorf("%d: not %v", id, want)
		}
	}
}
