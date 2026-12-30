package server

import (
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestPowerView(t *testing.T) {
	now := time.Date(2026, 3, 18, 12, 0, 0, 0, time.Local)
	if powerView(nil, "PC", now) != nil {
		t.Error("card without data")
	}
	runs := func(n int) []protocol.PowerSession {
		var ps []protocol.PowerSession
		for i := range n {
			start := now.AddDate(0, 0, -i).Add(-3 * time.Hour)
			ps = append(ps, protocol.PowerSession{Start: start, End: start.Add(time.Hour), EndKind: "shutdown", By: `pc\anna`})
		}
		return ps
	}
	// A few runs more than the limit are not worth hiding.
	if v := powerView(runs(12), "PC", now); v.More != 0 || v.Rows[11].Extra {
		t.Errorf("12 runs: %d hidden", v.More)
	}
	v := powerView(runs(13), "PC", now)
	if v.More != 3 || v.Rows[9].Extra || !v.Rows[10].Extra {
		t.Errorf("13 runs: %d hidden", v.More)
	}
	if v.Rows[0].User != "anna" || v.Rows[0].By != `pc\anna` || v.Rows[0].EndShort != "10:00" {
		t.Errorf("row %+v", v.Rows[0])
	}
}

func TestShortEnd(t *testing.T) {
	at := func(y, m, d, h, min int) time.Time { return time.Date(y, time.Month(m), d, h, min, 0, 0, time.Local) }
	for _, c := range []struct {
		start, end time.Time
		want       string
	}{
		{at(2026, 3, 17, 15, 46), at(2026, 3, 17, 18, 46), "18:46"},
		{at(2026, 3, 17, 21, 48), at(2026, 3, 18, 0, 11), "03-18 00:11"},
		{at(2026, 12, 31, 21, 48), at(2027, 1, 1, 0, 11), "2027-01-01 00:11"},
		{time.Time{}, at(2026, 3, 17, 18, 46), "2026-03-17 18:46"},
		{at(2026, 3, 17, 15, 46), time.Time{}, ""},
	} {
		if got := shortEnd(c.start, c.end); got != c.want {
			t.Errorf("shortEnd(%v, %v) = %q, want %q", c.start, c.end, got, c.want)
		}
	}
}

func TestLocalUser(t *testing.T) {
	for _, c := range []struct{ user, host, want string }{
		{`DESKTOP-DEMO001\anna`, "desktop-demo001", "anna"},
		{`WORKSTATION-RECE\anna`, "workstation-reception", `WORKSTATION-RECE\anna`}, // 16 characters: not the shortened name
		{`WORKSTATION-REC\anna`, "workstation-reception.example.org", "anna"},
		{`EXAMPLE\anna`, "PC", `EXAMPLE\anna`},
		{`NT AUTHORITY\SYSTEM`, "PC", `NT AUTHORITY\SYSTEM`},
		{"anna", "PC", "anna"},
		{"", "PC", ""},
	} {
		if got := localUser(c.user, c.host); got != c.want {
			t.Errorf("localUser(%q, %q) = %q, want %q", c.user, c.host, got, c.want)
		}
	}
}
