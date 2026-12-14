package agent

import "testing"

func TestUserSummary(t *testing.T) {
	if v, c := userSummary(nil, "full menu", "Windows 11 menu"); v != "no user signed in" || c != nil {
		t.Errorf("nobody: %q %v", v, c)
	}
	v, c := userSummary(map[string]bool{`PC\Bob`: false, `PC\Anna`: true, `PC\Carl`: true}, "full menu", "Windows 11 menu")
	if v != `full menu: PC\Anna, PC\Carl · Windows 11 menu: PC\Bob` || c == nil || *c {
		t.Errorf("mixed: %q %v", v, c)
	}
	if _, c := userSummary(map[string]bool{`PC\Anna`: true}, "full menu", "Windows 11 menu"); c == nil || !*c {
		t.Errorf("all full: %v", c)
	}
}

func TestSettingUsers(t *testing.T) {
	got := settingUsers(map[string]bool{`PC\\Bob`: false, `PC\\Anna`: true})
	if len(got) != 2 || got[0].User != `PC\\Anna` || !got[0].Set || got[1].Set {
		t.Errorf("users: %+v", got)
	}
}
