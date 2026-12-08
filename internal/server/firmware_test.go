package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestFirmwareRules(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "NAS", OS: "linux", Arch: "amd64", HardwareID: "HW"})
	now := time.Now()
	fw := &protocol.FirmwareInfo{MetadataUpdated: now.AddDate(0, 0, -40),
		Devices: []protocol.FirmwareDevice{
			{Name: "System Firmware", Vendor: "LENOVO", Version: "0.1.47", Updatable: true,
				Update: &protocol.FirmwareRelease{Version: "0.1.52", Urgency: "high", Released: now.AddDate(0, 0, -10), Issues: []string{"CVE-2025-1234"}, Summary: "System firmware"}},
			{Name: "WD Blue SN570", Version: "234110WD", Updatable: true, Update: &protocol.FirmwareRelease{Version: "234200WD", Urgency: "medium"}},
			{Name: "TPM", Version: "7.2.3.1"}},
		History: []protocol.FirmwareHistory{
			{Name: "WD Blue SN570", Version: "234200WD", State: "failed", Error: "device did not come back", Time: now.AddDate(0, 0, -2)},
			{Name: "Dock", Version: "2.0", State: "success", Time: now.AddDate(0, 0, -3)},
			{Name: "Dock", Version: "2.0", State: "failed", Time: now.AddDate(0, 0, -4)},
			{Name: "Old", Version: "1.0", State: "failed", Time: now.AddDate(0, 0, -60)},
			// Recorded as failed, but the device runs the new version.
			{Name: "TPM", Version: "7.2.3.1", State: "failed", Error: "expected 7.2.3.1 and got (null)", Time: now.AddDate(0, 0, -1)}}}
	sys := protocol.SystemInfo{OS: protocol.OSInfo{Family: "linux", Name: "Ubuntu 26.04"}, Security: protocol.SecurityInfo{SecureBoot: &protocol.SecureBootInfo{Supported: true}, HSI: &protocol.HSIInfo{Level: "HSI:1", RuntimeIssue: true,
		Attributes: []protocol.HSIAttribute{{ID: "org.fwupd.hsi.Uefi.SecureBoot", Name: "UEFI secure boot", Level: 1, Result: "enabled", Success: true},
			{ID: "org.fwupd.hsi.Iommu", Name: "IOMMU", Level: 2, Result: "not-found"}}}}}
	rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{
		protocol.CollectUpdates: {CollectedAt: now, Data: protocol.UpdatesData{Manager: "apt", RebootRequired: true, RebootReasons: []string{"linux-image-7.0.0-48-generic"}, Firmware: fw}},
		protocol.CollectSystem:  {CollectedAt: now, Data: sys}}}
	if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
		t.Fatalf("report: %d", code)
	}
	s.runAlerts(ctx, nil)
	got := map[string]string{}
	open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
	for _, a := range open {
		if strings.HasPrefix(a.Rule, "firmware_") {
			got[a.Rule+"/"+a.Subject] = a.Message
		}
	}
	// Both rules are on by default; only the high urgency update alerts.
	if len(got) != 2 || !strings.Contains(got["firmware_update_failed/WD Blue SN570"], "to 234200WD failed on") || !strings.Contains(got["firmware_update_failed/WD Blue SN570"], "device did not come back") ||
		!strings.Contains(got["firmware_update_available/System Firmware"], "System Firmware: firmware 0.1.52 available (high urgency, fixes CVE-2025-1234), installed 0.1.47") {
		t.Fatalf("default firmware alerts: %v", got)
	}

	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", map[string][]string{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	_, p := adm.get("/devices/" + er.DeviceID + "?tab=updates")
	if strings.Contains(p, "Why Windows waits") || !strings.Contains(p, "reboot-required.pkgs") {
		t.Error("Linux device shows the Windows reboot explanation")
	}
	for _, w := range []string{"Firmware <span class=\"sub\">(fwupd)</span>", "0.1.52", "CVE-2025-1234", "not updatable via fwupd", "days old – is fwupd-refresh.timer enabled?", "device did not come back", "the update was applied after all"} {
		if !strings.Contains(p, w) {
			t.Errorf("updates tab lacks %q", w)
		}
	}
	_, p = adm.get("/devices/" + er.DeviceID + "?tab=overview")
	if strings.Contains(p, "2023 certificates") {
		t.Error("empty 2023 certificates row")
	}
	for _, w := range []string{"Platform security", "HSI:1", "runtime issue", "1 of 2 checks passed", "IOMMU"} {
		if !strings.Contains(p, w) {
			t.Errorf("overview lacks %q", w)
		}
	}
}
