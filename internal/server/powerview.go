package server

import (
	"fmt"
	"strings"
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
	// Shorter forms for the list shown on phones.
	EndShort string // the date only if the run ended on another day than it started
	User     string // By without the device's own name
	Extra    bool   // hidden until "Show N more" is opened
}

const (
	powerRowsShown = 10 // runs shown before "Show N more"
	powerRowsSlack = 2  // do not hide fewer runs than this plus one
)

// PowerView is the power history card.
type PowerView struct {
	Rows []PowerRow
	More int // rows marked Extra
}

// powerView prepares the card for a device; nil without data.
func powerView(ps []protocol.PowerSession, hostname string, now time.Time) *PowerView {
	rows := powerRows(ps, now)
	if len(rows) == 0 {
		return nil
	}
	v := &PowerView{Rows: rows}
	collapse := len(rows) > powerRowsShown+powerRowsSlack
	for i := range rows {
		r := &rows[i]
		r.EndShort = shortEnd(r.Start, r.End)
		r.User = localUser(r.By, hostname)
		if collapse && i >= powerRowsShown {
			r.Extra = true
			v.More++
		}
	}
	return v
}

// shortEnd formats the end of a run next to its start: "18:46" on the same
// day, "12-30 00:11" on another one, with the year if that differs too.
func shortEnd(start, end time.Time) string {
	if end.IsZero() {
		return ""
	}
	s, e := start.In(time.Local), end.In(time.Local)
	switch {
	case start.IsZero() || s.Year() != e.Year():
		return fmtTime(end)
	case s.YearDay() != e.YearDay():
		return e.Format("01-02 15:04")
	default:
		return e.Format("15:04")
	}
}

// localUser drops the computer name of a local Windows account ("PC\anna" on
// PC); domain and system accounts stay complete. Windows shortens computer
// names to 15 characters there.
func localUser(user, hostname string) string {
	pc, name, ok := strings.Cut(user, `\`)
	if !ok || pc == "" || name == "" {
		return user
	}
	host, _, _ := strings.Cut(hostname, ".")
	if strings.EqualFold(pc, host) || len(host) > 15 && strings.EqualFold(pc, host[:15]) {
		return name
	}
	return user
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
