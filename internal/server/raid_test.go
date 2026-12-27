package server

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestRAIDRules(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "NAS", OS: "linux", Arch: "amd64", HardwareID: "HW"})
	now := time.Now()
	pct, resync, zero, three := 25.0, 5.7, int64(0), int64(3)
	arrays := []protocol.RAIDArray{
		// Degraded and rebuilding; checked recently.
		{Name: "md126", Level: "raid1", State: "clean", RaidDisks: 2, Degraded: 1, SyncAction: "recover", SyncPercent: &pct, MismatchCount: &zero,
			Members:   []protocol.RAIDMember{{Device: "sda1", State: "in_sync", Disk: "Example HDD (SATA, serial A)", Serial: "A"}, {Device: "sdb1", State: "faulty", Disk: "Example HDD (SATA, serial B)", Serial: "B"}},
			LastCheck: now.AddDate(0, 0, -10), LogSince: now.AddDate(0, 0, -120)},
		// Healthy, but last check 60 days ago, with mismatches.
		{Name: "md127", Level: "raid1", State: "clean", RaidDisks: 2, SyncAction: "idle", LastSyncAction: "check", MismatchCount: &three,
			NextCheck: now.AddDate(0, 0, 6), CheckSchedule: "systemd timer mdcheck_start",
			Members:   []protocol.RAIDMember{{Device: "nvme0n1p2", State: "in_sync"}, {Device: "nvme1n1p2", State: "in_sync"}},
			LastCheck: now.AddDate(0, 0, -60), LogSince: now.AddDate(0, 0, -120)},
		// Initial resync running; journal only 20 days back: scrub age unknown, no alert.
		{Name: "md1", Level: "raid1", State: "active", RaidDisks: 2, SyncAction: "resync", SyncPercent: &resync, LogSince: now.AddDate(0, 0, -20),
			Members: []protocol.RAIDMember{{Device: "sdc1", State: "in_sync"}, {Device: "sdd1", State: "in_sync"}}},
		// Read errors and bad blocks (overlapping on both members: lost).
		{Name: "md3", Level: "raid1", State: "clean", RaidDisks: 2, SyncAction: "idle", LastCheck: now.AddDate(0, 0, -5), LogSince: now.AddDate(0, 0, -120),
			Members: []protocol.RAIDMember{
				{Device: "sde1", Disk: "Example HDD (SATA, serial E)", Serial: "E", State: "in_sync", Errors: ptr(int64(7)), BadBlocks: []protocol.RAIDBadBlock{{Sector: 1000, Length: 8}}, BadSectors: 8},
				{Device: "sdf1", State: "in_sync", Errors: ptr(int64(0)), BadBlocks: []protocol.RAIDBadBlock{{Sector: 1004, Length: 8}}, BadSectors: 8}}},
		// RAID0: never degraded/checked.
		{Name: "md2", Level: "raid0", State: "clean", RaidDisks: 2, LogSince: now.AddDate(0, 0, -120)},
	}
	rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{protocol.CollectSMART: {CollectedAt: now, Data: protocol.SmartData{Source: "sysfs", Arrays: arrays}}}}
	if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
		t.Fatalf("report: %d", code)
	}
	s.runAlerts(ctx, nil)
	open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
	got := map[string]string{}
	for _, a := range open {
		if a.Rule != "device_enrolled" {
			got[a.Rule+"/"+a.Subject] = a.Message
		}
	}
	want := map[string]string{
		"raid_degraded/md126":      "degraded: 1 of 2 devices missing or failed (sdb1 faulty), rebuilding 25%. Failed: sdb1 – Example HDD (SATA, serial B). Still working: sda1 – Example HDD (SATA, serial A).",
		"raid_scrub/md127":         "last completed check (scrub) " + now.AddDate(0, 0, -60).Format("2006-01-02") + ", 60 days ago",
		"raid_mismatch/md127":      "found 3 mismatched blocks",
		"raid_read_errors/md3/E":   "sde1 – Example HDD (SATA, serial E) had 7 read errors",
		"raid_bad_blocks/md3/E":    "8 sectors in md's bad block log, some also bad on sdf1 – that data is lost",
		"raid_bad_blocks/md3/sdf1": "some also bad on sde1",
	}
	for k, w := range want {
		if !strings.Contains(got[k], w) {
			t.Errorf("%s: %q does not contain %q", k, got[k], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected alerts: %v", got)
	}

	// Disks tab and dashboard status.
	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", url.Values{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	_, p := adm.get("/devices/" + er.DeviceID + "?tab=disks")
	for _, w := range []string{"Software RAID", "md126", "rebuilding 25%", "sdb1", "(faulty)", "none since", "60 days ago", "7 read errors, 8 bad sectors", "in 6 days · systemd timer mdcheck_start", "unknown", "resync running · 5.7 %"} {
		if !strings.Contains(p, w) {
			t.Errorf("disks tab lacks %q", w)
		}
	}
	if strings.Contains(p, "%!") {
		t.Error("disks tab has a formatting error")
	}
	if d, _ := s.store.DeviceByID(ctx, er.DeviceID); d != nil {
		snaps, _ := s.store.Snapshots(ctx, d.ID)
		if row := s.deviceRow(*d, snaps, nil, now, 3600); row.DiskStatus != stCritical {
			t.Errorf("dashboard disk status %s, want critical", row.DiskStatus)
		}
	}
}
