package server

import (
	"fmt"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// PowerRow is a run of the device's OS on the Overview tab.
type PowerRow struct {
	protocol.PowerSession
	Running bool
	Uptime  string // "3 h 12 min"; empty when the end is unknown
	Asleep  string // "4× · 22 h 5 min"
	EndText string // "shut down", "restart", "unexpected"
}

// shortDuration formats a span as "17 min", "2 h 57 min", "3 d 4 h".
func shortDuration(d time.Duration) string {
	d = d.Round(time.Minute)
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		h := int(d.Hours())
		if m := int(d.Minutes()) % 60; m > 0 {
			return fmt.Sprintf("%d h %d min", h, m)
		}
		return fmt.Sprintf("%d h", h)
	default:
		days := int(d.Hours()) / 24
		if h := int(d.Hours()) % 24; h > 0 {
			return fmt.Sprintf("%d d %d h", days, h)
		}
		return fmt.Sprintf("%d d", days)
	}
}

// powerRows prepares the power history for the template; nil without data.
func powerRows(ps []protocol.PowerSession, now time.Time) []PowerRow {
	var rows []PowerRow
	for i, s := range ps {
		r := PowerRow{PowerSession: s}
		switch s.EndKind {
		case "shutdown":
			r.EndText = "shut down"
		case "restart", "unexpected":
			r.EndText = s.EndKind
		default:
			if !s.End.IsZero() {
				r.EndText = "ended"
			}
		}
		r.Running = i == 0 && s.End.IsZero() && s.EndKind == ""
		end := s.End
		if r.Running {
			end = now
		}
		if !s.Start.IsZero() && !end.IsZero() && end.After(s.Start) {
			r.Uptime = shortDuration(end.Sub(s.Start))
		}
		if s.SleepCount > 0 {
			r.Asleep = fmt.Sprintf("%d× · %s", s.SleepCount, shortDuration(time.Duration(s.SleepSeconds)*time.Second))
		}
		rows = append(rows, r)
	}
	return rows
}
