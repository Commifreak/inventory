package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestSoftwareIdentity(t *testing.T) {
	reg := func(name, version string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: name, Version: version, Source: "registry"}
	}
	same := [][2]protocol.SoftwareItem{
		{reg("7-Zip 23.01 (x64)", "23.01"), reg("7-Zip 24.08 (x64)", "24.08")},
		{reg("Python 3.12.1 (64-bit)", "3.12.1150.0"), reg("Python 3.12.4 (64-bit)", "3.12.4150.0")},
		{reg("Java 8 Update 401", "8.0.4010.10"), reg("Java 8 Update 431", "8.0.4310.10")},
		{reg("Mozilla Firefox (x64 de)", "133.0"), reg("Mozilla Firefox (x64 de)", "134.0.1")},
		{reg("Zoom Workplace", "6.2"), reg("zoom workplace", "6.3")},
	}
	for _, p := range same {
		if a, b := softwareIdentity(p[0]), softwareIdentity(p[1]); a == "" || a != b {
			t.Errorf("%q / %q: %q != %q", p[0].Name, p[1].Name, a, b)
		}
	}
	for _, n := range []string{"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810", "Microsoft Windows Desktop Runtime - 8.0.11 (x64)",
		"Microsoft .NET Runtime - 9.0.0 (x64)", "Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)", "Microsoft Edge WebView2 Runtime",
		"Windows App Runtime", "Update for Windows 10 for x64-based Systems (KB5001716)", "Microsoft Update Health Tools"} {
		if id := softwareIdentity(reg(n, "")); id != "" {
			t.Errorf("%q not ignored: %q", n, id)
		}
	}
	if softwareIdentity(reg("Mozilla Firefox", "")) == softwareIdentity(reg("Mozilla Thunderbird", "")) {
		t.Error("different programs share an identity")
	}
}

func TestSoftwareInstalledAlert(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	win := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW1"})
	lin := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "SRV", OS: "linux", Arch: "amd64", HardwareID: "HW2"})
	report := func(cred string, items ...protocol.SoftwareItem) {
		t.Helper()
		rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{protocol.CollectSoftware: {CollectedAt: time.Now(), Data: protocol.SoftwareData{Items: items}}}}
		if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", cred, rep, nil); code != 200 {
			t.Fatalf("report: %d", code)
		}
		s.runAlerts(ctx, nil)
	}
	alert := func(id string) string {
		open, _ := s.store.OpenAlertsForDevice(ctx, id)
		for _, a := range open {
			if a.Rule == "software_installed" {
				return a.Message
			}
		}
		return ""
	}
	events := func(id string) int {
		n, _ := s.store.CountEvents(ctx, id, protocol.EventSoftwareInstalled, time.Now().Add(-time.Hour), true)
		return n
	}
	firefox := protocol.SoftwareItem{Name: "Mozilla Firefox (x64 de)", Version: "133.0", Publisher: "Mozilla", Source: "registry", Scope: "machine", Arch: "x64"}
	sevenZip := protocol.SoftwareItem{Name: "7-Zip 23.01 (x64)", Version: "23.01", Source: "registry", Scope: "machine", Arch: "x64"}
	zoomA := protocol.SoftwareItem{Name: "Zoom Workplace", Version: "6.2", Source: "registry", Scope: `user:PC\anna`}

	// First inventory: baseline, nothing new.
	report(win.Credential, firefox, sevenZip, zoomA)
	if n := events(win.DeviceID); n != 0 {
		t.Fatalf("baseline created %d events", n)
	}
	// Updates, a second user's copy, runtimes: nothing new.
	ff2, zip2, zoomB := firefox, sevenZip, zoomA
	ff2.Version = "134.0"
	zip2.Name, zip2.Version = "7-Zip 24.08 (x64)", "24.08"
	zoomB.Scope, zoomB.Version = `user:PC\ben`, "6.3"
	vc := protocol.SoftwareItem{Name: "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810", Version: "14.40.33810.0", Source: "registry", Scope: "machine"}
	report(win.Credential, ff2, zip2, zoomA, zoomB, vc)
	if n := events(win.DeviceID); n != 0 {
		t.Fatalf("updates/runtimes created %d events", n)
	}
	// A new program: event, but the rule is off by default.
	vlc := protocol.SoftwareItem{Name: "VLC media player", Version: "3.0.21", Publisher: "VideoLAN", Source: "registry", Scope: "machine"}
	report(win.Credential, ff2, zip2, zoomA, zoomB, vc, vlc)
	if n := events(win.DeviceID); n != 1 {
		t.Fatalf("new program: %d events, want 1", n)
	}
	if m := alert(win.DeviceID); m != "" {
		t.Fatalf("alert although the rule is off by default: %s", m)
	}
	// Enabled: one alert listing the program.
	as := s.alertSettings(ctx)
	if as.Rules == nil {
		as.Rules = map[string]RuleConfig{}
	}
	as.Rules["software_installed"] = RuleConfig{Enabled: true, Severity: SevWarning, Params: map[string]float64{"hours": 168}}
	_ = s.store.PutSetting(ctx, setAlerts, as)
	s.runAlerts(ctx, nil)
	if m := alert(win.DeviceID); !strings.Contains(m, "New software: VLC media player 3.0.21 (VideoLAN)") {
		t.Fatalf("no alert for new software: %q", m)
	}
	// Removed and installed again: not new.
	report(win.Credential, ff2, zip2, zoomA, zoomB, vc)
	report(win.Credential, ff2, zip2, zoomA, zoomB, vc, vlc)
	if n := events(win.DeviceID); n != 1 {
		t.Fatalf("reinstall created events: %d", n)
	}

	// Linux packages never count.
	report(lin.Credential, protocol.SoftwareItem{Name: "bash", Version: "5.2", Source: "dpkg", Scope: "machine"})
	report(lin.Credential, protocol.SoftwareItem{Name: "bash", Version: "5.2", Source: "dpkg", Scope: "machine"}, protocol.SoftwareItem{Name: "htop", Version: "3.3", Source: "dpkg", Scope: "machine"})
	if n := events(lin.DeviceID); n != 0 || alert(lin.DeviceID) != "" {
		t.Fatalf("linux package created %d events", n)
	}
}
