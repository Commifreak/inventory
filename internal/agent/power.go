package agent

import (
	"cmp"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// Power history: the runs of the OS (start to shutdown) with their sleep
// phases. Built from events, so it is shared by the OS collectors and
// testable everywhere.

const (
	powerWindow      = 30 * 24 * time.Hour
	powerMaxSessions = 50
	powerMaxSleeps   = 20              // phases kept per run (totals count all)
	restartGap       = 5 * time.Minute // a start this soon after a shutdown: restart
)

type powerEventKind int

const (
	pwStart      powerEventKind = iota // OS started (cold boot or restart)
	pwStop                             // clean shutdown
	pwInitiated                        // shutdown/restart requested (who, by which program)
	pwSleep                            // a finished sleep phase (Start..End)
	pwUnexpected                       // the previous run ended without a clean shutdown
)

type powerEvent struct {
	kind       powerEventKind
	at         time.Time
	end        time.Time // pwSleep: wake time
	by, byProc string    // pwInitiated
}

// buildPowerSessions turns events (any order) into runs, newest first.
func buildPowerSessions(evs []powerEvent, now time.Time) []protocol.PowerSession {
	slices.SortStableFunc(evs, func(a, b powerEvent) int { return a.at.Compare(b.at) })
	var out []protocol.PowerSession
	var cur *protocol.PowerSession
	var stopped bool // cur ended cleanly
	closeCur := func(next time.Time) {
		if cur == nil {
			return
		}
		switch {
		case stopped && !next.IsZero() && next.Sub(cur.End) <= restartGap:
			cur.EndKind = "restart"
			if cur.ByProcess == byPowerButton { // the power button does not restart
				cur.ByProcess = "sign-in screen or setup"
			}
		case stopped:
			cur.EndKind = "shutdown"
		case !next.IsZero():
			cur.EndKind, cur.End = "unexpected", time.Time{}
		}
		out = append(out, *cur)
		cur, stopped = nil, false
	}
	open := func(at time.Time) {
		cur = &protocol.PowerSession{Start: at}
	}
	for _, e := range evs {
		switch e.kind {
		case pwStart:
			closeCur(e.at)
			open(e.at)
		case pwStop:
			if cur == nil {
				open(time.Time{})
			}
			cur.End, stopped = e.at, true
		case pwInitiated:
			if cur == nil {
				open(time.Time{})
			}
			if !stopped {
				cur.By, cur.ByProcess = e.by, e.byProc
			}
		case pwSleep:
			if cur == nil {
				open(time.Time{})
			}
			if !e.end.After(e.at) {
				continue
			}
			cur.SleepCount++
			cur.SleepSeconds += int64(e.end.Sub(e.at).Seconds())
			cur.Sleeps = append(cur.Sleeps, protocol.SleepPhase{Start: e.at, End: e.end})
			if len(cur.Sleeps) > powerMaxSleeps {
				cur.Sleeps = cur.Sleeps[1:]
			}
		case pwUnexpected:
			// Logged early in the run after the unclean one; the start event
			// already closed that run as unexpected.
		}
	}
	if cur != nil {
		if stopped {
			closeCur(time.Time{})
		} else {
			out = append(out, *cur) // still running
		}
	}
	cut := now.Add(-powerWindow)
	out = slices.DeleteFunc(out, func(s protocol.PowerSession) bool {
		return !s.End.IsZero() && s.End.Before(cut) || (s.Start.IsZero() && s.End.IsZero() && s.SleepCount == 0)
	})
	slices.Reverse(out)
	if len(out) > powerMaxSessions {
		out = out[:powerMaxSessions]
	}
	return out
}

// windowsPowerQuery selects the events of the Windows system log the power
// history needs (provider and event ID, language independent).
const windowsPowerQuery = "*[System[TimeCreated[timediff(@SystemTime) <= 2592000000] and (" +
	"(Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12 or EventID=13)) or " +
	"(Provider[@Name='User32'] and EventID=1074) or " +
	"(Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41 or EventID=506 or EventID=507)) or " +
	"(Provider[@Name='EventLog'] and EventID=6008) or " +
	"(Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1))]]"

// parseWindowsPower reads wevtutil XML of windowsPowerQuery:
//   - Kernel-General 12/13: the OS started / shut down cleanly
//   - User32 1074: shutdown or restart requested – param1 the program,
//     param7 the user
//   - Kernel-Power 41, EventLog 6008: the previous run ended uncleanly
//   - Power-Troubleshooter 1: back from sleep/hibernation (SleepTime, WakeTime)
//   - Kernel-Power 506/507: modern standby entered/left
func parseWindowsPower(out string, now time.Time) ([]protocol.PowerSession, error) {
	var x evtXML
	if err := decodeEvtXML(out, &x); err != nil {
		return nil, err
	}
	var evs []powerEvent
	var standby time.Time
	type rec struct {
		at   time.Time
		id   int
		prov string
		sid  string
		data map[string]string
	}
	var recs []rec
	for _, e := range x.Events {
		at, err := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
		if err != nil {
			continue
		}
		data := map[string]string{}
		for _, d := range e.Data {
			data[d.Name] = strings.TrimSpace(d.Value)
		}
		recs = append(recs, rec{at, e.System.EventID, e.System.Provider.Name, e.System.Security.UserID, data})
	}
	slices.SortFunc(recs, func(a, b rec) int { return a.at.Compare(b.at) })
	for _, r := range recs {
		switch {
		case strings.HasSuffix(r.prov, "Kernel-General") && r.id == 12:
			evs = append(evs, powerEvent{kind: pwStart, at: r.at})
		case strings.HasSuffix(r.prov, "Kernel-General") && r.id == 13:
			evs = append(evs, powerEvent{kind: pwStop, at: r.at})
		case r.prov == "User32" && r.id == 1074:
			system := r.sid == "S-1-5-18" || strings.HasSuffix(strings.ToUpper(r.data["param7"]), `\SYSTEM`)
			evs = append(evs, powerEvent{kind: pwInitiated, at: r.at, by: r.data["param7"], byProc: shutdownProgram(r.data["param1"], system)})
		case strings.HasSuffix(r.prov, "Kernel-Power") && r.id == 41, r.prov == "EventLog" && r.id == 6008:
			evs = append(evs, powerEvent{kind: pwUnexpected, at: r.at})
		case strings.HasSuffix(r.prov, "Power-Troubleshooter") && r.id == 1:
			sleep, err1 := time.Parse(time.RFC3339Nano, r.data["SleepTime"])
			wake, err2 := time.Parse(time.RFC3339Nano, r.data["WakeTime"])
			if err1 == nil && err2 == nil {
				evs = append(evs, powerEvent{kind: pwSleep, at: sleep, end: wake})
			}
		case strings.HasSuffix(r.prov, "Kernel-Power") && r.id == 506:
			standby = r.at
		case strings.HasSuffix(r.prov, "Kernel-Power") && r.id == 507:
			if !standby.IsZero() {
				evs = append(evs, powerEvent{kind: pwSleep, at: standby, end: r.at})
				standby = time.Time{}
			}
		}
	}
	return buildPowerSessions(evs, now), nil
}

// byPowerButton: winlogon requested the shutdown as LocalSystem – the power
// button (seen on a real notebook) or the sign-in screen's power menu. For a
// restart buildPowerSessions names it "sign-in screen or setup" (seen during
// Windows setup).
const byPowerButton = "power button or sign-in screen"

// shutdownProgram names the program behind a shutdown request (User32 1074
// param1, e.g. `C:\WINDOWS\system32\winlogon.exe (PC)`). system: requested
// as LocalSystem (SID S-1-5-18).
func shutdownProgram(p string, system bool) string {
	if i := strings.Index(p, " ("); i > 0 {
		p = p[:i]
	}
	name := strings.ToLower(filepath.Base(strings.ReplaceAll(p, `\`, "/")))
	switch name {
	case "", ".":
		return ""
	case "winlogon.exe":
		if system {
			return byPowerButton
		}
		return "Start menu"
	case "explorer.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe":
		return "Start menu"
	case "trustedinstaller.exe", "mousocoreworker.exe", "usoclient.exe", "wuauclt.exe", "musnotification.exe", "musnotificationux.exe",
		"monotificationux.exe": // restart notification of Windows Update (Windows 11)
		return "Windows Update"
	case "shutdown.exe":
		return "shutdown command"
	case "inventory-agent.exe":
		return "Inventory agent"
	}
	return filepath.Base(strings.ReplaceAll(p, `\`, "/"))
}

// parseJournalBoots reads `journalctl --list-boots -o json`: per boot its
// first and last journal entry (microseconds). A boot that follows within a
// few minutes counts as a restart; whether the others ended cleanly is not
// known.
func parseJournalBoots(out string, now time.Time) []protocol.PowerSession {
	type boot struct {
		First int64 `json:"first_entry"`
		Last  int64 `json:"last_entry"`
	}
	var boots []boot
	if json.Unmarshal([]byte(out), &boots) != nil {
		return nil
	}
	slices.SortFunc(boots, func(a, b boot) int { return cmp.Compare(a.First, b.First) })
	var out2 []protocol.PowerSession
	for i, b := range boots {
		s := protocol.PowerSession{Start: time.UnixMicro(b.First)}
		if i < len(boots)-1 {
			s.End = time.UnixMicro(b.Last)
			if time.UnixMicro(boots[i+1].First).Sub(s.End) <= restartGap {
				s.EndKind = "restart"
			}
		}
		out2 = append(out2, s)
	}
	cut := now.Add(-powerWindow)
	out2 = slices.DeleteFunc(out2, func(s protocol.PowerSession) bool { return !s.End.IsZero() && s.End.Before(cut) })
	slices.Reverse(out2)
	if len(out2) > powerMaxSessions {
		out2 = out2[:powerMaxSessions]
	}
	return out2
}
