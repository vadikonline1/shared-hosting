package cron

import "testing"

func TestSiteUserRefuses(t *testing.T) {
	for _, j := range []Job{
		{User: "", Dir: "/home/a.ro"},
		{User: "root", Dir: "/root"},
		{User: "hpanel", Dir: "/var/lib/hpanel"},
		{User: "hp_x;id", Dir: "/home/a.ro"},
		{User: "hp_nosuchuser_zz", Dir: "/home/a.ro"},
	} {
		if _, _, err := SiteUser(j); err == nil {
			t.Errorf("accepted %+v", j)
		}
	}
}
