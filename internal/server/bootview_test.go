package server

import (
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestBootView(t *testing.T) {
	now := time.Now()
	boots := []protocol.BootRecord{{Time: now, TotalMs: 50100}, {Time: now.AddDate(0, 0, -20), TotalMs: 117838}}
	slow := []protocol.BootDelay{{Name: "Windows Search", Kind: "service", Ms: 4200}}

	// Latest boot flagged (old agents send no slowest_boot).
	v := bootView(&protocol.BootPerf{Boots: boots, Slowest: slow}, protocol.OSInfo{Family: protocol.OSWindows}, protocol.UsersInfo{})
	if v.SlowestFrom != "" || v.NoneHint != "" || len(v.Slowest) != 1 {
		t.Errorf("latest: %+v", v)
	}
	// Findings of an earlier boot.
	v = bootView(&protocol.BootPerf{Boots: boots, Slowest: slow, SlowestBoot: boots[1].Time}, protocol.OSInfo{Family: protocol.OSWindows}, protocol.UsersInfo{})
	if !strings.HasPrefix(v.SlowestFrom, "From the boot on "+fmtTime(boots[1].Time)+" (1 min 58 s)") {
		t.Errorf("earlier boot: %q", v.SlowestFrom)
	}
	// Nothing flagged at all.
	v = bootView(&protocol.BootPerf{Boots: boots}, protocol.OSInfo{Family: protocol.OSWindows}, protocol.UsersInfo{})
	if v.NoneHint == "" || len(v.Slowest) != 0 {
		t.Errorf("nothing flagged: %+v", v)
	}
	// Linux: blame of the current boot, no Windows hints.
	v = bootView(&protocol.BootPerf{Boots: boots}, protocol.OSInfo{Family: protocol.OSLinux}, protocol.UsersInfo{})
	if v.NoneHint != "" || v.SlowestFrom != "" {
		t.Errorf("linux: %+v", v)
	}
}

func TestBootViewStale(t *testing.T) {
	now := time.Now()
	old := []protocol.BootRecord{{Time: now.AddDate(-1, -7, 0), TotalMs: 108081}}
	full := &protocol.EventLogStatus{Enabled: ptr(true), Retain: true, MaxBytes: 1052672, FileBytes: 1052672}
	v := bootView(&protocol.BootPerf{Boots: old, Log: full}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-time.Hour)}, protocol.UsersInfo{})
	if !v.Stale || !strings.Contains(v.StaleHint, "No boot was recorded since") || !strings.Contains(v.StaleHint, "full and set to keep old events") {
		t.Errorf("stale full: %+v", v)
	}
	v = bootView(&protocol.BootPerf{Boots: old, Log: &protocol.EventLogStatus{Enabled: ptr(false)}}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now}, protocol.UsersInfo{})
	if !strings.Contains(v.StaleHint, "disabled") {
		t.Errorf("disabled: %q", v.StaleHint)
	}
	// Log fine, but nobody signed in since the start (kiosk/server use).
	ok := &protocol.EventLogStatus{Enabled: ptr(true), MaxBytes: 1052672, FileBytes: 69632}
	v = bootView(&protocol.BootPerf{Boots: old, Log: ok}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-24 * time.Hour)},
		protocol.UsersInfo{LastLogons: []protocol.UserLogon{{User: "PC\\User", Time: now.AddDate(0, 0, -23)}}})
	if !strings.Contains(v.StaleHint, "nobody has signed in since the last start (last sign-in") {
		t.Errorf("no sign-in: %q", v.StaleHint)
	}
	v = bootView(&protocol.BootPerf{Boots: old, Log: ok}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-24 * time.Hour)},
		protocol.UsersInfo{CurrentUsers: []string{"PC\\User (Console, active)"}})
	if !strings.Contains(v.StaleHint, "accepts new events, yet Windows records no boots") {
		t.Errorf("signed in: %q", v.StaleHint)
	}
	// Full but overwriting, diagnostics switched off by a tuning tool.
	off := &protocol.EventLogStatus{Enabled: ptr(true), MaxBytes: 1052672, FileBytes: 1052672, DiagnosticsOff: []string{"wdi_context_log"}}
	v = bootView(&protocol.BootPerf{Boots: old, Log: off}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-time.Hour)},
		protocol.UsersInfo{CurrentUsers: []string{"PC\\User (Console, active)"}})
	if !strings.Contains(v.StaleHint, "boot diagnostics are switched off: the WdiContextLog trace is disabled") {
		t.Errorf("diagnostics off: %q", v.StaleHint)
	}
	// Newest entry of the log: written nothing since, or only no boots.
	signedIn := protocol.UsersInfo{CurrentUsers: []string{"PC\\User (Console, active)"}}
	silent := &protocol.EventLogStatus{Enabled: ptr(true), MaxBytes: 1052672, FileBytes: 1052672, LastEvent: old[0].Time.Add(2 * time.Minute), LastEventID: 100}
	v = bootView(&protocol.BootPerf{Boots: old, Log: silent}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-time.Hour)}, signedIn)
	if !strings.Contains(v.StaleHint, "has written nothing to it since "+fmtDate(silent.LastEvent)+" (newest entry: boot event 100)") {
		t.Errorf("silent log: %q", v.StaleHint)
	}
	writing := &protocol.EventLogStatus{Enabled: ptr(true), MaxBytes: 1052672, FileBytes: 1052672, LastEvent: now.Add(-30 * time.Minute), LastEventID: 200}
	v = bootView(&protocol.BootPerf{Boots: old, Log: writing}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-time.Hour)}, signedIn)
	if !strings.Contains(v.StaleHint, "still writes the log (newest entry: shutdown event 200 on") {
		t.Errorf("writing log: %q", v.StaleHint)
	}
	// Other entries after the last boot, but none for months either.
	stopped := &protocol.EventLogStatus{Enabled: ptr(true), MaxBytes: 1052672, FileBytes: 1052672, LastEvent: now.AddDate(0, -4, 0), LastEventID: 500}
	v = bootView(&protocol.BootPerf{Boots: old, Log: stopped}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-time.Hour)}, signedIn)
	if !strings.Contains(v.StaleHint, "stopped measuring boots and has written nothing to it at all since "+fmtDate(stopped.LastEvent)+" (newest entry: event 500)") {
		t.Errorf("stopped log: %q", v.StaleHint)
	}
	off.DiagnosticsOff = []string{"wdi_system_host"}
	v = bootView(&protocol.BootPerf{Boots: old, Log: off}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-time.Hour)}, signedIn)
	if !strings.Contains(v.StaleHint, "the Diagnostic System Host service is disabled") {
		t.Errorf("system host off: %q", v.StaleHint)
	}
	// Current measurements are not stale.
	v = bootView(&protocol.BootPerf{Boots: []protocol.BootRecord{{Time: now.Add(-2 * time.Hour), TotalMs: 50000}}}, protocol.OSInfo{Family: protocol.OSWindows, BootTime: now.Add(-2 * time.Hour)}, protocol.UsersInfo{})
	if v.Stale {
		t.Errorf("current boot marked stale: %+v", v)
	}
}
