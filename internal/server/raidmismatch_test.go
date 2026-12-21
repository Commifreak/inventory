package server

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestMismatchReset(t *testing.T) {
	boot := time.Date(2026, 12, 17, 8, 21, 0, 0, time.UTC)
	zero := int64(0)
	base := protocol.RAIDArray{Name: "md0", Level: "raid10", RaidDisks: 4, SyncAction: "idle", LastSyncAction: "idle", MismatchCount: &zero,
		LastCheck: boot.AddDate(0, 0, -11)}
	for name, c := range map[string]struct {
		mod  func(*protocol.RAIDArray)
		boot time.Time
		want bool
	}{
		"check before boot":     {func(*protocol.RAIDArray) {}, boot, true},
		"no check in journal":   {func(a *protocol.RAIDArray) { a.LastCheck = time.Time{} }, boot, true},
		"check after boot":      {func(a *protocol.RAIDArray) { a.LastCheck = boot.Add(time.Hour) }, boot, false},
		"md knows a check":      {func(a *protocol.RAIDArray) { a.LastSyncAction = "check" }, boot, false},
		"check running":         {func(a *protocol.RAIDArray) { a.SyncAction = "check" }, boot, false},
		"boot time unknown":     {func(*protocol.RAIDArray) {}, time.Time{}, false},
		"no redundancy (raid0)": {func(a *protocol.RAIDArray) { a.Level = "raid0" }, boot, false},
	} {
		a := base
		c.mod(&a)
		if got := mismatchReset(a, c.boot); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// After a reboot without a check since, the Disks tab shows the reset count
// as unknown instead of 0.
func TestMismatchResetUI(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "NAS", OS: "linux", Arch: "amd64", HardwareID: "HW"})
	now := time.Now()
	boot := now.AddDate(0, 0, -4)
	zero := int64(0)
	arrays := []protocol.RAIDArray{
		{Name: "md0", Level: "raid1", State: "clean", RaidDisks: 2, SyncAction: "idle", LastSyncAction: "idle", MismatchCount: &zero, LastCheck: now.AddDate(0, 0, -15), LogSince: now.AddDate(0, 0, -40)},
		{Name: "md1", Level: "raid1", State: "clean", RaidDisks: 2, SyncAction: "idle", LastSyncAction: "check", MismatchCount: &zero, LastCheck: now.AddDate(0, 0, -1), LogSince: now.AddDate(0, 0, -40)},
	}
	rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{
		protocol.CollectSystem: {CollectedAt: now, Data: protocol.SystemInfo{OS: protocol.OSInfo{Family: "linux", Name: "Ubuntu", BootTime: boot}}},
		protocol.CollectSMART:  {CollectedAt: now, Data: protocol.SmartData{Source: "sysfs", Arrays: arrays}},
	}}
	if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
		t.Fatalf("report: %d", code)
	}
	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", url.Values{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	_, p := adm.get("/devices/" + er.DeviceID + "?tab=disks")
	if n := strings.Count(p, "reset at boot ("+boot.Format("2006-01-02")+"), no check since"); n != 1 {
		t.Errorf("reset note %d times, want 1 (md0 only)", n)
	}
}

// A mismatch alert stays open after a reboot (count reset, no check since)
// and resolves only when a new check finds no mismatches.
func TestMismatchAlertKeptAfterReboot(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "NAS", OS: "linux", Arch: "amd64", HardwareID: "HW"})
	now := time.Now()
	report := func(at time.Time, lastSync string, mismatches int64) {
		a := protocol.RAIDArray{Name: "md0", Level: "raid1", State: "clean", RaidDisks: 2, SyncAction: "idle", LastSyncAction: lastSync, MismatchCount: &mismatches,
			LastCheck: at.Add(-time.Hour), LogSince: at.AddDate(0, 0, -40)}
		rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{protocol.CollectSMART: {CollectedAt: at, Data: protocol.SmartData{Source: "sysfs", Arrays: []protocol.RAIDArray{a}}}}}
		if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
			t.Fatalf("report: %d", code)
		}
		s.runAlerts(ctx, nil)
	}
	mismatchOpen := func() string {
		open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
		for _, a := range open {
			if a.Rule == "raid_mismatch" && a.Subject == "md0" {
				return a.Message
			}
		}
		return ""
	}
	report(now.Add(-2*time.Hour), "check", 12)
	if m := mismatchOpen(); !strings.Contains(m, "12 mismatched blocks") {
		t.Fatalf("no mismatch alert: %q", m)
	}
	// Reboot: md reports idle and a reset count.
	report(now.Add(-time.Hour), "idle", 0)
	if m := mismatchOpen(); !strings.Contains(m, "12 mismatched blocks") {
		t.Errorf("alert resolved by the reset count: %q", m)
	}
	// A new check without mismatches resolves it.
	report(now, "check", 0)
	if m := mismatchOpen(); m != "" {
		t.Errorf("alert still open after a clean check: %q", m)
	}
}
