package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// TestRealReports runs raw exports of real devices through the server:
// REAL_REPORTS=<directory with the JSON files of a raw export>. It ingests
// each report, lists the alerts the default rules raise (sorted, to compare
// two versions of the code) and renders every page. The exports are private
// and never part of the repository; without REAL_REPORTS the test is skipped.
func TestRealReports(t *testing.T) {
	dir := os.Getenv("REAL_REPORTS")
	if dir == "" {
		t.Skip("REAL_REPORTS not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) == 0 {
		t.Fatalf("no exports in %s", dir)
	}
	s, ts, _ := newTestServer(t)
	ctx := t.Context()
	toks, _ := s.store.ListTokens(ctx)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", url.Values{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	as := s.alertSettings(ctx)
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var ex struct {
			Device struct {
				Hostname, OS, Arch string
				AgentVersion       string `json:"agent_version"`
			}
			Sections map[string]struct {
				CollectedAt time.Time `json:"collected_at"`
				Error       string    `json:"error"`
				Warnings    []string  `json:"warnings"`
				Data        json.RawMessage
			}
		}
		if err := json.Unmarshal(b, &ex); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		s.limiter = newRateLimiter() // more devices than enrollments per minute
		er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: ex.Device.Hostname, OS: ex.Device.OS, Arch: ex.Device.Arch, HardwareID: name})
		rep := protocol.Report{AgentVersion: ex.Device.AgentVersion, Sections: map[string]protocol.Section{}}
		var now time.Time
		for k, sec := range ex.Sections {
			rep.Sections[k] = protocol.Section{CollectedAt: sec.CollectedAt, Error: sec.Error, Warnings: sec.Warnings, Data: sec.Data}
			if sec.CollectedAt.After(now) {
				now = sec.CollectedAt
			}
		}
		if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
			t.Errorf("%s: report: %d", name, code)
			continue
		}
		d, err := s.store.DeviceByID(ctx, er.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		snaps, err := s.store.Snapshots(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		// Judged at the time of the export, not today.
		d.LastSeenAt = now
		var lines []string
		for _, f := range s.evaluateDevice(ctx, d, snaps, as, now.Add(time.Minute)).findings {
			if f.Rule != "device_enrolled" {
				lines = append(lines, fmt.Sprintf("  %-8s %s: %s", f.Severity, f.Rule, f.Message))
			}
		}
		slices.Sort(lines)
		t.Logf("%s: %d alert(s)\n%s", name, len(lines), strings.Join(lines, "\n"))

		for _, tab := range []string{"overview", "disks", "updates", "software", "autostart", "events", "alerts", "agent", "raw"} {
			_, p := adm.get("/devices/" + d.ID + "?tab=" + tab)
			if !strings.Contains(p, "</html>") {
				t.Errorf("%s: tab %s not rendered completely", name, tab)
			}
			for _, bad := range []string{"%!", "&lt;nil&gt;", "0001-01-01"} {
				if i := strings.Index(p, bad); i >= 0 && tab != "raw" {
					t.Errorf("%s: tab %s contains %q: %q", name, tab, bad, p[max(0, i-80):min(len(p), i+80)])
				}
			}
		}
	}
	for _, p := range []string{"/", "/alerts", "/software", "/devices/devices.csv", "/software.csv"} {
		if code, b := adm.get(p); code != 200 || strings.Contains(b, "%!(") {
			t.Errorf("%s: %d", p, code)
		}
	}
}
