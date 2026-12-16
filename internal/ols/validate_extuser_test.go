package ols

import "testing"

func TestValidateExtUser(t *testing.T) {
	main := "virtualhost site_a {\n  configFile /c/vhosts/site_a.conf\n}\n"
	vh := func(u string) map[string]string {
		return map[string]string{"site_a.conf": "extprocessor lsphp_a {\n  extUser " + u + "\n  extGroup " + u + "\n}\n"}
	}
	if err := Validate(main, vh("hp_a_ro"), "/c/vhosts"); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"root", "hpanel", "hp_", "hp_a;x"} {
		if Validate(main, vh(u), "/c/vhosts") == nil {
			t.Errorf("extUser %q accepted", u)
		}
	}
}
