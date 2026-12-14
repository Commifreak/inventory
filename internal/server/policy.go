package server

import (
	"slices"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// policySetting describes a setting the agents can enforce. The list is
// fixed in the agent (protocol.EnforceableSettings); the server only decides
// per scope whether a setting is not managed, monitored or enforced.
type policySetting struct {
	Name   string
	OS     string // protocol.OSWindows, …
	Label  string
	Target string // the value the policy expects, for messages
	Tip    string
	Note   string // when a change takes effect
}

var policyCatalog = []policySetting{
	{protocol.SettingFastStartupOff, protocol.OSWindows, "Turn off fast startup", "fast startup off",
		"With fast startup, Shut down hibernates the Windows kernel instead of ending it: drivers and pending updates are not started fresh and Windows does not measure the boot. Turned off, Shut down really shuts down and the next power on is a cold boot. Restart is not affected either way.",
		"Takes effect at the next shutdown."},
	{protocol.SettingFullContextMenu, protocol.OSWindows, "Full right-click menu (Windows 11)", "the full menu for every user",
		"Windows 11 shows a shortened right-click menu in Explorer and hides the rest behind \"Show more options\". The agent sets a registry value for every signed-in user so the full menu shows right away. Not an official Microsoft setting – a feature update may stop it from working. Windows 10 always shows the full menu.",
		"Takes effect when the user signs in again (or Explorer restarts)."},
	{protocol.SettingBatteryPercent, protocol.OSWindows, "Show the battery percentage (Windows 11)", "the battery percentage shown for every user",
		"Shows the charge in percent next to the battery icon in the taskbar (Settings → Power & battery, Windows 11 24H2 and later). The agent sets it for every signed-in user. Devices without a battery are not affected.",
		"Takes effect when the user signs in again (or Explorer restarts)."},
	{protocol.SettingStartMobileDeviceOff, protocol.OSWindows, "Hide the mobile device panel in Start (Windows 11)", "the panel hidden for every user",
		"Windows 11 shows a linked phone (Phone Link) in the Start menu. The agent turns off \"Show mobile device in Start\" (Settings → Personalization → Start) for every signed-in user.",
		"Takes effect when the user signs in again."},
}

func policySettingByName(name string) (policySetting, bool) {
	for _, p := range policyCatalog {
		if p.Name == name {
			return p, true
		}
	}
	return policySetting{}, false
}

// hasPolicies reports whether there are settings for devices on os.
func hasPolicies(os string) bool {
	return slices.ContainsFunc(policyCatalog, func(p policySetting) bool { return p.OS == os })
}

// policyModes are the modes a scope can choose; "" = inherit (areas and
// devices only).
var policyModes = []string{store.PolicyOff, store.PolicyMonitor, store.PolicyEnforce}

func policyModeLabel(mode string) string {
	switch mode {
	case store.PolicyOff:
		return "not managed"
	case store.PolicyMonitor:
		return "monitor"
	case store.PolicyEnforce:
		return "enforce"
	}
	return "inherit"
}

func validPolicyMode(mode string, inherit bool) bool {
	return slices.Contains(policyModes, mode) || (inherit && mode == "")
}

// effectivePolicy is the mode that applies to a device and where it comes
// from (global, area, device).
type effectivePolicy struct {
	Mode   string
	Source string
}

// Managed reports whether the setting has a target value (monitor, enforce).
func (e effectivePolicy) Managed() bool {
	return e.Mode == store.PolicyMonitor || e.Mode == store.PolicyEnforce
}

// effectivePolicies resolves device > area > global; settings without any
// policy are absent (not managed).
func effectivePolicies(all []store.Policy, areaID int64, deviceID string) map[string]effectivePolicy {
	out := map[string]effectivePolicy{}
	rank := map[string]int{}
	for _, p := range all {
		var r int
		var src string
		switch {
		case p.DeviceID != "":
			if p.DeviceID != deviceID {
				continue
			}
			r, src = 3, "device"
		case p.AreaID != 0:
			if p.AreaID != areaID {
				continue
			}
			r, src = 2, "area"
		default:
			r, src = 1, "global"
		}
		if r > rank[p.Setting] {
			rank[p.Setting] = r
			out[p.Setting] = effectivePolicy{Mode: p.Mode, Source: src}
		}
	}
	return out
}

// enforcedSettings lists the settings the agent of a device on os enforces.
func enforcedSettings(eff map[string]effectivePolicy, os string) []string {
	var out []string
	for _, p := range policyCatalog {
		if p.OS == os && eff[p.Name].Mode == store.PolicyEnforce {
			out = append(out, p.Name)
		}
	}
	return out
}

// settingState returns the state an agent reported for a setting.
func settingState(diag *store.AgentDiagnostics, name string) *protocol.SettingState {
	if diag == nil {
		return nil
	}
	for i := range diag.Data.Settings {
		if diag.Data.Settings[i].Name == name {
			return &diag.Data.Settings[i]
		}
	}
	return nil
}

// Compliance of a reported state with a managed policy.
const (
	compliantYes     = "yes"
	compliantNo      = "no"
	compliantUnknown = "unknown" // not reported, nobody signed in, not enforced yet
	compliantNA      = "n/a"     // does not apply to the device
)

func compliance(st *protocol.SettingState, eff effectivePolicy) string {
	switch {
	case st == nil:
		return compliantUnknown
	case st.NotApplicable != "":
		return compliantNA
	case st.Compliant == nil:
		return compliantUnknown
	case *st.Compliant:
		return compliantYes
	case eff.Mode == store.PolicyEnforce && !st.Enforced && st.Error == "":
		return compliantUnknown // the agent picks the policy up at its next check-in
	}
	return compliantNo
}

// policyView is a row of the device's Policies tab.
type policyView struct {
	policySetting
	State     *protocol.SettingState // nil: the agent did not report it
	Effective effectivePolicy
	Override  string // the device's own mode, "" = inherit
	Status    string // compliant* (only for managed settings)
	Waiting   bool   // enforced, the agent has not picked it up yet
	Pending   bool   // changed by the agent since the last start
}

// policyViews combines policies and the reported state for a device.
func policyViews(d *store.Device, all []store.Policy, diag *store.AgentDiagnostics, boot time.Time) []policyView {
	eff := effectivePolicies(all, d.AreaID, d.ID)
	var out []policyView
	for _, p := range policyCatalog {
		if p.OS != d.OS {
			continue
		}
		v := policyView{policySetting: p, State: settingState(diag, p.Name), Effective: eff[p.Name]}
		for _, pol := range all {
			if pol.DeviceID == d.ID && pol.Setting == p.Name {
				v.Override = pol.Mode
			}
		}
		if v.Effective.Managed() {
			v.Status = compliance(v.State, v.Effective)
		}
		if v.State != nil {
			v.Waiting = v.Effective.Mode == store.PolicyEnforce && !v.State.Enforced && v.State.NotApplicable == ""
			v.Pending = !v.State.ChangedAt.IsZero() && v.State.ChangedAt.After(boot)
		}
		out = append(out, v)
	}
	return out
}
