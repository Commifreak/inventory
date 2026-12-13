package server

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// BootView prepares the boot performance card.
type BootView struct {
	Last        protocol.BootRecord
	Phases      string // "main path 25 s · post boot 36 s"
	Median      string // of the listed boots
	Count       int
	Trend       trend
	Slowest     []BootDelayView
	SlowestHint string
	SlowestFrom string // the slowest items belong to an earlier boot
	NoneHint    string // nothing flagged
	FastStartup bool
	Windows     bool
	// Stale: the latest measured boot is days older than the device's last
	// start – the OS stopped recording boots; StaleHint says why if known.
	Stale     bool
	StaleHint string
}

type BootDelayView struct {
	Name, File, Kind, Time string
}

// fmtMs formats a duration in milliseconds ("850 ms", "4.2 s", "1 min 21 s").
func fmtMs(ms int64) string {
	switch {
	case ms < 1000:
		return fmt.Sprintf("%d ms", ms)
	case ms < 60000:
		return fmt.Sprintf("%.1f s", float64(ms)/1000)
	}
	return fmt.Sprintf("%d min %d s", ms/60000, (ms%60000+500)/1000)
}

func bootView(bp *protocol.BootPerf, osi protocol.OSInfo, users protocol.UsersInfo) *BootView {
	if bp == nil || (len(bp.Boots) == 0 && len(bp.Slowest) == 0) {
		return nil
	}
	v := &BootView{Windows: osi.Family == protocol.OSWindows, FastStartup: bp.FastStartup != nil && *bp.FastStartup, Count: len(bp.Boots)}
	if len(bp.Boots) > 0 {
		v.Last = bp.Boots[0]
		var parts []string
		for _, p := range v.Last.Phases {
			parts = append(parts, p.Name+" "+fmtMs(p.Ms))
		}
		v.Phases = strings.Join(parts, " · ")
		totals := make([]int64, 0, len(bp.Boots))
		for _, b := range bp.Boots {
			totals = append(totals, b.TotalMs)
		}
		slices.Sort(totals)
		v.Median = fmtMs(totals[len(totals)/2])
		v.Trend = trend{Name: "Boot duration", Unit: "s", MinSpan: 10}
		for i := len(bp.Boots) - 1; i >= 0; i-- {
			b := bp.Boots[i]
			v.Trend.Points = append(v.Trend.Points, trendPoint{T: b.Time, V: float64(b.TotalMs/100) / 10})
		}
	}
	if v.Count > 0 && !osi.BootTime.IsZero() && v.Last.Time.Before(osi.BootTime.Add(-48*time.Hour)) {
		v.Stale = true
		v.StaleHint = fmt.Sprintf("No boot was recorded since %s, although the device last started on %s.", fmtDate(v.Last.Time), fmtDate(osi.BootTime))
		if v.Windows {
			v.StaleHint += " " + logHint(bp.Log, users, osi.BootTime, v.Last.Time)
		}
	}
	for _, d := range bp.Slowest {
		v.Slowest = append(v.Slowest, BootDelayView{Name: d.Name, File: d.File, Kind: d.Kind, Time: fmtMs(d.Ms)})
	}
	if v.Windows {
		v.SlowestHint = "What Windows flagged as slowing down the boot, with the delay it caused. Windows only reports boots it considers slow."
		if len(v.Slowest) == 0 && v.Count > 0 {
			v.NoneHint = "Windows flagged nothing as slowing down the measured boots."
		}
		if !bp.SlowestBoot.IsZero() && v.Count > 0 && !bp.SlowestBoot.Equal(v.Last.Time) {
			from := "From the boot on " + fmtTime(bp.SlowestBoot)
			for _, b := range bp.Boots {
				if b.Time.Equal(bp.SlowestBoot) {
					from += " (" + fmtMs(b.TotalMs) + ")"
				}
			}
			v.SlowestFrom = from + " – Windows flagged nothing for the latest boot."
		}
	} else {
		v.SlowestHint = "Units that took longest to start in the current boot (systemd-analyze blame); they partly start in parallel."
	}
	return v
}

// logHint explains why Windows stopped writing the Diagnostics-Performance
// log, from its configuration.
func logHint(l *protocol.EventLogStatus, users protocol.UsersInfo, boot, measured time.Time) string {
	const where = "Event Viewer → Applications and Services Logs → Microsoft → Windows → Diagnostics-Performance → Operational"
	var lastLogon time.Time
	for _, u := range users.LastLogons {
		if u.Time.After(lastLogon) {
			lastLogon = u.Time
		}
	}
	signedIn := len(users.CurrentUsers) > 0 || !lastLogon.Before(boot)
	switch {
	case l == nil:
		return "Check the log in the " + where + "."
	case l.Enabled != nil && !*l.Enabled:
		return "The Diagnostics-Performance log is disabled – enable it in the " + where + "."
	case l.Retain && l.MaxBytes > 0 && l.FileBytes*100 >= l.MaxBytes*95:
		return "The Diagnostics-Performance log is full and set to keep old events – in the " + where + " → Properties choose \"Overwrite events as needed\" or clear the log."
	}
	if len(l.DiagnosticsOff) > 0 {
		names := map[string]string{
			"wdi_policy":       "the policy \"Windows Boot Performance Diagnostics\" is turned off",
			"wdi_context_log":  "the WdiContextLog trace is disabled",
			"dps":              "the Diagnostic Policy Service is disabled",
			"wdi_system_host":  "the Diagnostic System Host service is disabled",
			"wdi_service_host": "the Diagnostic Service Host service is disabled",
		}
		var parts []string
		for _, d := range l.DiagnosticsOff {
			if n, ok := names[d]; ok {
				parts = append(parts, n)
			}
		}
		if len(parts) > 0 {
			return "Windows' boot diagnostics are switched off: " + strings.Join(parts, ", ") + " – often done by tuning or debloat tools."
		}
	}
	if !signedIn {
		msg := "Windows only measures boots that end with a user signing in, and nobody has signed in since the last start"
		if !lastLogon.IsZero() {
			msg += " (last sign-in " + fmtDate(lastLogon) + ")"
		}
		return msg + "."
	}
	const tools = "tuning or debloat tools often turn off the Windows boot diagnostics; check the " + where + "."
	switch {
	case l.LastEvent.IsZero():
		return "The log is enabled and accepts new events, yet Windows records no boots – " + tools
	case l.LastEvent.Before(measured.Add(24 * time.Hour)):
		// Nothing after the last measured boot and its follow-up events.
		return fmt.Sprintf("The log is enabled, yet Windows has written nothing to it since %s (newest entry: %s) – %s", fmtDate(l.LastEvent), diagPerfEvent(l.LastEventID), tools)
	case l.LastEvent.Before(boot.Add(-48 * time.Hour)):
		// Other entries for a while after the last boot, then nothing either.
		return fmt.Sprintf("The log is enabled, yet Windows stopped measuring boots and has written nothing to it at all since %s (newest entry: %s) – %s", fmtDate(l.LastEvent), diagPerfEvent(l.LastEventID), tools)
	}
	return fmt.Sprintf("Windows still writes the log (newest entry: %s on %s) but no boot measurements – %s", diagPerfEvent(l.LastEventID), fmtDate(l.LastEvent), tools)
}

// diagPerfEvent names a Diagnostics-Performance event by its ID range.
func diagPerfEvent(id int) string {
	kind := map[int]string{1: "boot", 2: "shutdown", 3: "standby/resume", 4: "system responsiveness"}[id/100]
	if kind == "" {
		return fmt.Sprintf("event %d", id)
	}
	return fmt.Sprintf("%s event %d", kind, id)
}
