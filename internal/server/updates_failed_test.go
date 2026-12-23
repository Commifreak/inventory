package server

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// 0x80240016 (another installation running, restart pending) is no failed
// update: neither for the rule nor in the history. An earlier real failure
// of the same update still counts.
func TestUpdateBlocked(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	now := time.Now()
	h := func(title, result, hr string, minutesAgo int) protocol.UpdateHistoryEntry {
		return protocol.UpdateHistoryEntry{Title: title, Result: result, HResult: hr, Date: now.Add(-time.Duration(minutesAgo) * time.Minute), Operation: "Installation"}
	}
	history := []protocol.UpdateHistoryEntry{ // newest first
		h("Never retried", "Failed", "0x80240016", 10),
		h("Retried", "Succeeded", "", 9), h("Retried", "Failed", "0x80240016", 11),
		h("Really broken", "Failed", "0x80240016", 5), h("Really broken", "Failed", "0x80070103", 60),
		h("Repaired", "Failed", "0x80240016", 5), h("Repaired", "Succeeded", "", 30), h("Repaired", "Failed", "0x80240034", 60),
		h("Download failed", "Failed", "0x80240034", 20), h("Download stuck", "Failed", "0x80240034", 3*24*60),
	}
	rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{protocol.CollectUpdates: {CollectedAt: now, Data: protocol.UpdatesData{Manager: "Windows Update", LastSearch: now, History: history}}}}
	if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
		t.Fatalf("report: %d", code)
	}
	s.runAlerts(ctx, nil)
	msg := ""
	open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
	for _, a := range open {
		if a.Rule == "updates_failed" {
			msg = a.Message
		}
	}
	if want := "2 update(s) failed: Download stuck (0x80240034); Really broken (0x80070103)"; msg != want {
		t.Errorf("alert %q, want %q", msg, want)
	}

	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", url.Values{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	_, p := adm.get("/devices/" + er.DeviceID + "?tab=updates")
	if n, f := strings.Count(p, ">Postponed<"), strings.Count(p, `st-critical">Failed<`); n != 4 || f != 4 {
		t.Errorf("history: %d postponed (want 4), %d failed (want 4)", n, f)
	}
	if _, p := adm.get("/"); !strings.Contains(p, ">2 failed<") {
		t.Error("device list: not 2 failed updates")
	}
}

// Failed downloads count only once Windows searched again 48 hours later.
func TestUpdateFailedDownload(t *testing.T) {
	failed := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		result, hr string
		search     time.Time
		want       bool
	}{
		{"Failed", "0x80240034", failed.Add(-time.Hour), false}, // device off since
		{"Failed", "0x80240034", failed.Add(47 * time.Hour), false},
		{"Failed", "0x80240034", failed.Add(48 * time.Hour), true},
		{"Aborted", "0x80246007", failed.Add(time.Hour), false},
		{"Failed", "0x80240034", time.Time{}, true}, // time of the search unknown
		{"Failed", "0x80070103", failed.Add(time.Minute), true},
		{"Failed", "", failed, true},
		{"Succeeded", "", failed.Add(72 * time.Hour), false},
	} {
		if got := updateFailed(protocol.UpdateHistoryEntry{Result: c.result, HResult: c.hr, Date: failed}, c.search); got != c.want {
			t.Errorf("%s %s, search %s after: %v", c.result, c.hr, c.search.Sub(failed), got)
		}
	}
}
