package agent

import "testing"

func TestContextMenuSummary(t *testing.T) {
	if v, c := contextMenuSummary(nil); v != "no user signed in" || c != nil {
		t.Errorf("nobody: %q %v", v, c)
	}
	v, c := contextMenuSummary(map[string]bool{`PC\Bob`: false, `PC\Anna`: true, `PC\Carl`: true})
	if v != `full menu: PC\Anna, PC\Carl · Windows 11 menu: PC\Bob` || c == nil || *c {
		t.Errorf("mixed: %q %v", v, c)
	}
	if _, c := contextMenuSummary(map[string]bool{`PC\Anna`: true}); c == nil || !*c {
		t.Errorf("all full: %v", c)
	}
}
