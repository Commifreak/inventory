package server

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// Disks missing from the latest report are listed as "Previously seen disks"
// from the SMART history.
func TestFormerDisks(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	now := time.Now()
	ok := true
	internal := protocol.Disk{Device: "Disk 0", Model: "Internal NVMe", Serial: "INT-1", System: true, SizeBytes: 512e9, HealthPassed: &ok}
	usb := protocol.Disk{Device: "Disk 1", Model: "USB Stick", Serial: "USB-1", External: true, Bus: "USB", SizeBytes: 64e9, HealthPassed: &ok}
	report := func(at time.Time, disks ...protocol.Disk) {
		rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{protocol.CollectSMART: {CollectedAt: at, Data: protocol.SmartData{Source: "smartctl", Disks: disks}}}}
		if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
			t.Fatalf("report: %d", code)
		}
	}
	report(now.AddDate(0, 0, -3), internal, usb)
	report(now, internal)
	// A disk from before model/size were stored.
	if _, err := s.store.DB.Exec(`INSERT INTO smart_history(device_id, serial, day, ts) VALUES(?,?,?,?)`, er.DeviceID, "OLD-1", "2026-01-01", now.AddDate(0, 0, -40).Unix()); err != nil {
		t.Fatal(err)
	}

	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", url.Values{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	_, p := adm.get("/devices/" + er.DeviceID + "?tab=disks")
	i := strings.Index(p, "Previously seen disks")
	if i < 0 {
		t.Fatal("no previously seen disks")
	}
	former := p[i:]
	for _, w := range []string{"USB Stick", "USB-1", "59.6 GiB", "external", "3 days ago", "OLD-1", "unknown", "40 days ago"} {
		if !strings.Contains(former, w) {
			t.Errorf("former disks lack %q", w)
		}
	}
	if strings.Contains(former, "INT-1") {
		t.Error("a connected disk is listed as previously seen")
	}
	if strings.Index(former, "USB-1") > strings.Index(former, "OLD-1") {
		t.Error("not sorted by last seen")
	}

	// Reconnected: no longer listed (the old disk still is).
	report(now.Add(time.Minute), internal, usb)
	_, p = adm.get("/devices/" + er.DeviceID + "?tab=disks")
	if i := strings.Index(p, "Previously seen disks"); i < 0 || strings.Contains(p[i:], "USB-1") || !strings.Contains(p[i:], "OLD-1") {
		t.Error("reconnected disk still listed, or old disk missing")
	}
}
