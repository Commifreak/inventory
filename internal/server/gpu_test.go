package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestGPUErrorsRule(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "GAMER", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	now := time.Now()
	rep := protocol.Report{AgentVersion: "0.0.9", Sections: map[string]protocol.Section{protocol.CollectEvents: {CollectedAt: now, Data: protocol.EventsData{Since: now.Add(-24 * time.Hour),
		Events: []protocol.CriticalEvent{
			{Kind: protocol.EventGPUError, Time: now.Add(-time.Hour), Source: "Display", EventID: 4101, Device: "amdkmdag", Message: "Display driver amdkmdag stopped responding and has successfully recovered.", Key: "evt|900"},
			{Kind: protocol.EventGPUError, Time: now.Add(-30 * time.Minute), Source: "Windows Error Reporting", EventID: 1001, Message: "Graphics driver hang (LiveKernelEvent 141: video engine timeout) in amdkmdag.sys", Key: "app|51"}}}}}}
	if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
		t.Fatalf("report: %d", code)
	}
	s.runAlerts(ctx, nil)
	open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
	found := ""
	for _, a := range open {
		if a.Rule == "gpu_errors" {
			found = a.Message
		}
	}
	if !strings.Contains(found, "2 graphics driver crash(es)") || !strings.Contains(found, "LiveKernelEvent 141") {
		t.Fatalf("gpu alert: %q", found)
	}
	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", map[string][]string{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	if _, p := adm.get("/devices/" + er.DeviceID + "?tab=events"); !strings.Contains(p, `badge st-warning">graphics`) {
		t.Error("events tab lacks the graphics badge")
	}
}
