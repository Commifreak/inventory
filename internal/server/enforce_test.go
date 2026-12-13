package server

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// TestEnforceSettings: superadmins choose per area which Windows settings the
// agents enforce; check-ins of Windows devices carry them, the device tab
// shows the reported state.
func TestEnforceSettings(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	api := ts.URL + protocol.APIPrefix
	win := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-WIN", OS: "windows", Arch: "amd64", HardwareID: "HW-W", MachineID: "M-W"})
	lin := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "srv-lin", OS: "linux", Arch: "amd64", HardwareID: "HW-L", MachineID: "M-L"})
	checkin := func(cred string, diag *protocol.AgentDiagnostics) []string {
		t.Helper()
		var cr protocol.CheckinResponse
		if code := postJSON(t, api+"/checkin", cred, protocol.CheckinRequest{AgentVersion: "0.0.9", Diagnostics: diag}, &cr); code != 200 {
			t.Fatalf("checkin: %d", code)
		}
		return cr.Config.Enforce
	}
	if e := checkin(win.Credential, nil); len(e) != 0 {
		t.Fatalf("enforced without policy: %v", e)
	}

	admin, _ := s.store.UserByName(ctx, "admin")
	_ = s.store.SetPassword(ctx, admin.ID, admin.PasswordHash, false)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/settings/areas/1", url.Values{"name": {"Default"}, "enforce": {protocol.SettingFastStartupOff, "reg add HKLM"}})
	if a, _ := s.store.AreaByID(ctx, 1); !slices.Equal(a.Enforce, []string{protocol.SettingFastStartupOff}) {
		t.Fatalf("area enforce: %v", a.Enforce)
	}
	if e := checkin(win.Credential, nil); !slices.Equal(e, []string{protocol.SettingFastStartupOff}) {
		t.Errorf("windows check-in: %v", e)
	}
	if e := checkin(lin.Credential, nil); len(e) != 0 {
		t.Errorf("linux check-in: %v", e)
	}
	audit, _ := s.store.ListAudit(ctx, 20, true, nil)
	if !slices.ContainsFunc(audit, func(a store.AuditEntry) bool {
		return a.Action == "area.enforce" && strings.Contains(a.Details, "agents enforce Turn off fast startup")
	}) {
		t.Error("policy change not audited")
	}

	// Area admins cannot change the policy.
	addUser(t, s, "bob", false, 1)
	bob, _ := login(t, ts, "bob", "area-password-123")
	bob.post("/settings/areas/1", url.Values{"recipients": {"bob@example.com"}, "enforce": {protocol.SettingFullContextMenu}})
	if a, _ := s.store.AreaByID(ctx, 1); !slices.Equal(a.Enforce, []string{protocol.SettingFastStartupOff}) {
		t.Errorf("bob changed the policy: %v", a.Enforce)
	}
	if _, p := bob.get("/settings/areas"); !strings.Contains(p, "Windows settings the agents enforce: Turn off fast startup") || strings.Contains(p, `name="enforce"`) {
		t.Error("area admins should see the policy read-only")
	}

	// The device tab shows the reported state.
	checkin(win.Credential, &protocol.AgentDiagnostics{Settings: []protocol.SettingState{
		{Name: protocol.SettingFastStartupOff, Compliant: ptr(true), Value: "fast startup off", Enforced: true, ChangedAt: time.Now()},
	}})
	_, p := adm.get("/devices/" + win.DeviceID + "?tab=settings")
	for _, want := range []string{"fast startup off", "changed by the agent", "Takes effect at the next shutdown.", "enforced", "not reported – the agent is too old", "not managed"} {
		if !strings.Contains(p, want) {
			t.Errorf("settings tab lacks %q", want)
		}
	}
	if _, p := adm.get("/devices/" + lin.DeviceID); strings.Contains(p, "?tab=settings") {
		t.Error("linux device has a Windows settings tab")
	}
}
