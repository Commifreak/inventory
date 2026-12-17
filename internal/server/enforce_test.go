package server

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

func TestEffectivePolicies(t *testing.T) {
	all := []store.Policy{
		{Setting: "a", Mode: store.PolicyMonitor},                 // global
		{AreaID: 2, Setting: "a", Mode: store.PolicyEnforce},      // area 2
		{AreaID: 3, Setting: "b", Mode: store.PolicyEnforce},      // other area
		{DeviceID: "d1", Setting: "a", Mode: store.PolicyOff},     // device override
		{DeviceID: "d9", Setting: "b", Mode: store.PolicyMonitor}, // other device
	}
	if e := effectivePolicies(all, 2, "d2"); e["a"] != (effectivePolicy{store.PolicyEnforce, "area"}) || e["b"].Mode != "" {
		t.Errorf("area device: %+v", e)
	}
	if e := effectivePolicies(all, 2, "d1"); e["a"] != (effectivePolicy{store.PolicyOff, "device"}) {
		t.Errorf("override: %+v", e)
	}
	if e := effectivePolicies(all, 5, "d5"); e["a"] != (effectivePolicy{store.PolicyMonitor, "global"}) {
		t.Errorf("global: %+v", e)
	}
}

// TestPolicies: global, area and device policies decide what Windows agents
// enforce; area admins manage their area's column and their devices; the
// rules report deviations and re-applied settings.
func TestPolicies(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	api := ts.URL + protocol.APIPrefix
	areaB, _ := s.store.CreateArea(ctx, "Workshop", "")
	tokB, _ := s.store.CreateToken(ctx, randomToken(24), "Workshop", areaB.ID)
	win := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-WIN", OS: "windows", Arch: "amd64", HardwareID: "HW-W", MachineID: "M-W"})
	lin := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "srv-lin", OS: "linux", Arch: "amd64", HardwareID: "HW-L", MachineID: "M-L"})
	winB := enroll(t, ts, tokB.Token, protocol.Identity{Hostname: "PC-B", OS: "windows", Arch: "amd64", HardwareID: "HW-B", MachineID: "M-B"})
	checkin := func(cred string, settings ...protocol.SettingState) []string {
		t.Helper()
		var cr protocol.CheckinResponse
		var diag *protocol.AgentDiagnostics
		if settings != nil {
			diag = &protocol.AgentDiagnostics{Settings: settings}
		}
		if code := postJSON(t, api+"/checkin", cred, protocol.CheckinRequest{AgentVersion: "0.0.9", Diagnostics: diag}, &cr); code != 200 {
			t.Fatalf("checkin: %d", code)
		}
		return cr.Config.Enforce
	}
	if e := checkin(win.Credential); len(e) != 0 {
		t.Fatalf("enforced without policy: %v", e)
	}

	admin, _ := s.store.UserByName(ctx, "admin")
	_ = s.store.SetPassword(ctx, admin.ID, admin.PasswordHash, false)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	// Global: monitor fast startup; area 1: enforce it; bogus values ignored.
	adm.post("/settings/policies", url.Values{
		"p_0_" + protocol.SettingFastStartupOff:  {store.PolicyMonitor},
		"p_1_" + protocol.SettingFastStartupOff:  {store.PolicyEnforce},
		"p_1_" + protocol.SettingFullContextMenu: {"reg add HKLM"},
	})
	if e := checkin(win.Credential); !slices.Equal(e, []string{protocol.SettingFastStartupOff}) {
		t.Errorf("area 1 check-in: %v", e)
	}
	if e := checkin(winB.Credential); len(e) != 0 {
		t.Errorf("workshop (global monitor only) enforces %v", e)
	}
	if e := checkin(lin.Credential); len(e) != 0 {
		t.Errorf("linux check-in: %v", e)
	}
	audit, _ := s.store.ListAudit(ctx, 20, true, nil)
	if !slices.ContainsFunc(audit, func(a store.AuditEntry) bool {
		return a.Action == "policy.changed" && strings.Contains(a.Details, "Global: Fast startup (Off): not managed → monitor")
	}) {
		t.Error("global policy change not audited")
	}

	// Area admins: their area's column and their devices, nothing else.
	addUser(t, s, "bob", false, areaB.ID)
	bob, _ := login(t, ts, "bob", "area-password-123")
	bid := strconv.FormatInt(areaB.ID, 10)
	bob.post("/settings/policies", url.Values{
		"p_0_" + protocol.SettingFastStartupOff:           {store.PolicyEnforce},
		"p_1_" + protocol.SettingFastStartupOff:           {store.PolicyOff},
		"p_" + bid + "_" + protocol.SettingBatteryPercent: {store.PolicyEnforce},
	})
	all, _ := s.store.ListPolicies(ctx)
	if eff := effectivePolicies(all, 1, win.DeviceID); eff[protocol.SettingFastStartupOff].Mode != store.PolicyEnforce {
		t.Errorf("bob changed area 1: %+v", eff)
	}
	if eff := effectivePolicies(all, areaB.ID, winB.DeviceID); eff[protocol.SettingFastStartupOff].Mode != store.PolicyMonitor || eff[protocol.SettingBatteryPercent].Mode != store.PolicyEnforce {
		t.Errorf("workshop policies: %+v", eff)
	}
	if code, _ := bob.post("/devices/"+win.DeviceID+"/policies", url.Values{"p_" + protocol.SettingFastStartupOff: {store.PolicyOff}}); code != 404 {
		t.Errorf("bob set a policy on a device of area 1: %d", code)
	}
	bob.post("/devices/"+winB.DeviceID+"/policies", url.Values{"p_" + protocol.SettingFastStartupOff: {store.PolicyEnforce}})
	if e := checkin(winB.Credential); !slices.Equal(e, []string{protocol.SettingFastStartupOff, protocol.SettingBatteryPercent}) {
		t.Errorf("workshop device with override: %v", e)
	}
	if _, p := bob.get("/settings/policies"); !strings.Contains(p, `name="p_`+bid+`_`) || strings.Contains(p, `name="p_0_`) || strings.Contains(p, `name="p_1_`) {
		t.Error("bob's policies page offers the wrong columns")
	}

	// Monitored and deviating: alert; enforced and re-applied: event.
	adm.post("/devices/"+win.DeviceID+"/policies", url.Values{"p_" + protocol.SettingStartMobileDeviceOff: {store.PolicyMonitor}})
	now := time.Now()
	ok := func(name string, changed time.Time) protocol.SettingState {
		return protocol.SettingState{Name: name, Compliant: ptr(true), Value: "fine", Enforced: name == protocol.SettingFastStartupOff, ChangedAt: changed}
	}
	panel := protocol.SettingState{Name: protocol.SettingStartMobileDeviceOff, Compliant: ptr(false), Value: "panel shown: PC\\anna",
		Users: []protocol.SettingUser{{User: "PC\\anna"}, {User: "PC\\ben", Set: true}}}
	checkin(win.Credential, ok(protocol.SettingFastStartupOff, now.Add(-time.Hour)), panel)
	checkin(win.Credential, ok(protocol.SettingFastStartupOff, now), panel)
	s.runAlerts(ctx, nil)
	open, _ := s.store.OpenAlertsForDevice(ctx, win.DeviceID)
	got := map[string]string{}
	for _, a := range open {
		got[a.Rule+"/"+a.Subject] = a.Message
	}
	if m := got["policy_deviation/"+protocol.SettingStartMobileDeviceOff]; !strings.Contains(m, "Phone panel in Start (Windows 11) is Shown for anna – the policy (monitor) expects Hidden.") {
		t.Errorf("deviation alert: %q (%v)", m, got)
	}
	if m := got["policy_reapplied/"]; !strings.Contains(m, "Policy re-applied: Fast startup – it had been changed back (or a new user signed in); the agent set it to Off again.") {
		t.Errorf("re-applied alert: %q (%v)", m, got)
	}
	// Unknown state (nobody signed in) keeps the open alert.
	checkin(win.Credential, ok(protocol.SettingFastStartupOff, now), protocol.SettingState{Name: protocol.SettingStartMobileDeviceOff, Value: "no user signed in"})
	s.runAlerts(ctx, nil)
	if a, _ := s.store.OpenAlertsForDevice(ctx, win.DeviceID); !slices.ContainsFunc(a, func(a store.Alert) bool { return a.Rule == "policy_deviation" }) {
		t.Error("unknown state resolved the alert")
	}
	// As required again: resolved.
	checkin(win.Credential, ok(protocol.SettingFastStartupOff, now), ok(protocol.SettingStartMobileDeviceOff, time.Time{}))
	s.runAlerts(ctx, nil)
	if a, _ := s.store.OpenAlertsForDevice(ctx, win.DeviceID); slices.ContainsFunc(a, func(a store.Alert) bool { return a.Rule == "policy_deviation" }) {
		t.Error("deviation alert not resolved")
	}

	// Pages.
	_, p := adm.get("/devices/" + win.DeviceID + "?tab=policies")
	for _, want := range []string{"✓ as required", "inherit · enforce Off (area Default)", "monitor Hidden – this device", "not reported – the agent is too old", `name="p_` + protocol.SettingStartMobileDeviceOff + `"`} {
		if !strings.Contains(p, want) {
			t.Errorf("device policies tab lacks %q", want)
		}
	}
	if _, p := adm.get("/settings/policies"); !strings.Contains(p, "with its own policy</summary>") || !strings.Contains(p, `href="/devices/`+win.DeviceID+`?tab=policies">`) {
		t.Error("policies page does not list the devices with their own policy")
	}
	if _, p := adm.get("/settings/policies"); !strings.Contains(p, "pending – state not known yet</summary>") || !strings.Contains(p, "not reported (agent too old or no check-in yet)") {
		t.Error("policies page does not list pending devices with a reason")
	}
	// Just switched to enforce, the agent has not applied it yet.
	adm.post("/devices/"+win.DeviceID+"/policies", url.Values{"p_" + protocol.SettingStartMobileDeviceOff: {store.PolicyEnforce}})
	checkin(win.Credential, ok(protocol.SettingFastStartupOff, now), panel)
	if _, p := adm.get("/devices/" + win.DeviceID + "?tab=policies"); !strings.Contains(p, "the agent changes it at its next check-in") || strings.Contains(p, "not known yet") {
		t.Error("pending enforcement not shown as such")
	}
	if _, p := adm.get("/devices/" + lin.DeviceID); strings.Contains(p, "?tab=policies") {
		t.Error("linux device has a Policies tab")
	}
	if _, p := adm.get("/settings/policies"); !strings.Contains(p, "1 of 1 as required") || !strings.Contains(p, "Workshop") {
		t.Errorf("policies page lacks compliance or areas")
	}
	if _, p := adm.get("/settings/alerts"); !strings.Contains(p, "without such policies this rule does nothing") {
		t.Error("alert rule hint missing")
	}
	// Leaving enforce: the save message says that nothing is undone.
	const kept = "stay as they are on the devices"
	if _, p := adm.post("/settings/policies", url.Values{"p_1_" + protocol.SettingFullContextMenu: {store.PolicyMonitor}}); strings.Contains(p, kept) {
		t.Error("note shown although nothing left enforce")
	}
	if _, p := adm.post("/settings/policies", url.Values{"p_1_" + protocol.SettingFastStartupOff: {""}}); !strings.Contains(p, kept) {
		t.Error("area enforce → inherit (global monitor): note missing")
	}
	if _, p := adm.post("/devices/"+win.DeviceID+"/policies", url.Values{"p_" + protocol.SettingStartMobileDeviceOff: {store.PolicyMonitor}}); !strings.Contains(p, kept) {
		t.Error("device enforce → monitor: note missing")
	}
}

// TestPolicyPendingNote: the "takes effect …" note after a change only for
// settings that do not take effect right away.
func TestPolicyPendingNote(t *testing.T) {
	boot := time.Now().Add(-time.Hour)
	diag := &store.AgentDiagnostics{Data: protocol.AgentDiagnostics{Settings: []protocol.SettingState{
		{Name: protocol.SettingFastStartupOff, Compliant: ptr(true), Enforced: true, ChangedAt: time.Now()},
		{Name: protocol.SettingBatteryPercent, Compliant: ptr(true), Enforced: true, ChangedAt: time.Now()},
	}}}
	got := map[string]bool{}
	for _, v := range policyViews(&store.Device{ID: "d", OS: protocol.OSWindows}, nil, diag, boot) {
		got[v.Name] = v.Pending
	}
	if !got[protocol.SettingFastStartupOff] || got[protocol.SettingBatteryPercent] {
		t.Errorf("pending: %v", got)
	}
}

// The catalog follows protocol.EnforceableSettings and is ordered by group
// (in the order groups first appear), then by label.
func TestPolicyCatalogOrder(t *testing.T) {
	if len(policyCatalog) != len(protocol.EnforceableSettings) {
		t.Fatalf("catalog has %d settings, protocol %d", len(policyCatalog), len(protocol.EnforceableSettings))
	}
	seen := map[string]bool{}
	for i, ps := range policyCatalog {
		if ps.Name != protocol.EnforceableSettings[i] {
			t.Errorf("position %d: catalog %s, protocol %s", i, ps.Name, protocol.EnforceableSettings[i])
		}
		if ps.Group == "" {
			t.Errorf("%s has no group", ps.Name)
		}
		if i == 0 {
			seen[ps.Group] = true
			continue
		}
		prev := policyCatalog[i-1]
		switch {
		case ps.OS != prev.OS:
			seen = map[string]bool{ps.Group: true}
		case ps.Group != prev.Group:
			if seen[ps.Group] {
				t.Errorf("group %q is split (at %s)", ps.Group, ps.Name)
			}
			seen[ps.Group] = true
		case strings.ToLower(ps.Label) < strings.ToLower(prev.Label):
			t.Errorf("%q should come before %q", ps.Label, prev.Label)
		}
	}
}
