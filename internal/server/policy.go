package server

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// policySetting describes a setting the agents can enforce. The list is
// fixed in the agent (protocol.EnforceableSettings); the server only decides
// per scope whether a setting is not managed, monitored or enforced.
type policySetting struct {
	Name    string
	OS      string // protocol.OSWindows, …
	Label   string // what the setting is about ("Fast startup")
	Group   string // section in the lists ("Explorer"); the catalog is ordered by group, then label
	SetWord string // the state a policy expects ("Off")
	// UnsetWord is the other state, which is also Windows' default ("On").
	UnsetWord string
	PerUser   bool // set per signed-in user
	Tip       string
	Note      string // when a change takes effect
	Immediate bool   // takes effect right away (no note after a change)
}

var policyCatalog = []policySetting{
	{protocol.SettingFastStartupOff, protocol.OSWindows, "Fast startup", "System", "Off", "On", false,
		"With fast startup (the Windows default), Shut down hibernates the Windows kernel instead of ending it: drivers and pending updates are not started fresh and Windows does not measure the boot. A policy turns it off, so Shut down really shuts down and the next power on is a cold boot. Restart is not affected either way.",
		"Takes effect at the next shutdown.", false},
	{protocol.SettingExplorerThisPC, protocol.OSWindows, "Explorer opens to", "Explorer", "This PC", "Home", true,
		"A new Explorer window opens to Home (Quick access on Windows 10) by default. A policy makes it open to This PC with the drives (Folder options → Open File Explorer to) for every signed-in user.",
		"Takes effect when the user signs in again (or Explorer restarts).", false},
	{protocol.SettingShowFileExtensions, protocol.OSWindows, "File name extensions in Explorer", "Explorer", "Shown", "Hidden", true,
		"Explorer hides known file name extensions by default, so \"invoice.pdf.exe\" looks like \"invoice.pdf\". A policy shows them (Explorer → View → Show → File name extensions) for every signed-in user.",
		"Takes effect when the user signs in again (or Explorer restarts).", false},
	{protocol.SettingShowHiddenFiles, protocol.OSWindows, "Hidden files in Explorer", "Explorer", "Shown", "Hidden", true,
		"Shows files and folders marked as hidden (Explorer → View → Show → Hidden items) for every signed-in user. Protected operating system files stay hidden.",
		"Takes effect when the user signs in again (or Explorer restarts).", false},
	{protocol.SettingFullContextMenu, protocol.OSWindows, "Right-click menu (Windows 11)", "Explorer", "Full", "Compact", true,
		"Windows 11 shows a compact right-click menu in Explorer and hides the rest behind \"Show more options\". A policy has the agent set a registry value for every signed-in user so the full menu shows right away. Not an official Microsoft setting – a feature update may stop it from working. Windows 10 always shows the full menu.",
		"Takes effect when the user signs in again (or Explorer restarts).", false},
	{protocol.SettingBatteryPercent, protocol.OSWindows, "Battery percentage in the taskbar (Windows 11)", "Start and taskbar", "Shown", "Hidden", true,
		"The charge in percent next to the battery icon in the taskbar (Settings → Power & battery, Windows 11 24H2 and later; hidden by default). A policy shows it for every signed-in user. Devices without a battery are not affected.",
		"Takes effect right away.", true},
	{protocol.SettingStartMobileDeviceOff, protocol.OSWindows, "Phone panel in Start (Windows 11)", "Start and taskbar", "Hidden", "Shown", true,
		"Windows 11 shows a linked phone (Phone Link) in the Start menu by default. A policy turns off \"Show mobile device in Start\" (Settings → Personalization → Start) for every signed-in user. Not applicable without the Phone Link app (e.g. LTSC editions).",
		"Takes effect when the user signs in again.", false},
	{protocol.SettingStartWebSearchOff, protocol.OSWindows, "Web results in the Start search", "Start and taskbar", "Off", "On", true,
		"The search in Start and the taskbar also shows web results. A policy turns them off for every signed-in user, so the search only finds apps, settings and files: it sets the official group policy \"Turn off display of recent search entries in the File Explorer search box\" (which also hides the recent searches in Explorer's search box) and turns off \"Allow web search apps to show results\" (Settings → Privacy & security → Search) of the search Windows 11 got with the December 2026 update. \"On\" means web results are allowed; in the EU they may still not appear when no web search app provides them.",
		"Takes effect when the user signs in again.", false},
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

// pendingReason says why the state of a managed setting is not known.
func pendingReason(st *protocol.SettingState, eff effectivePolicy) string {
	switch {
	case st == nil:
		return "not reported (agent too old or no check-in yet)"
	case st.Compliant == nil && st.Value != "":
		return st.Value // e.g. "no user signed in"
	case st.Compliant == nil:
		return "state not known"
	case eff.Mode == store.PolicyEnforce && !st.Enforced:
		return "the agent applies it at its next check-in"
	}
	return "state not known"
}

// stateChip is a state shown as a badge, with the users it applies to
// (per-user settings).
type stateChip struct {
	Word string
	Who  string
	Set  bool // the policy's target state; false = Windows' default
}

// shortUser drops the computer or domain part of a user name.
func shortUser(u string) string {
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		return u[i+1:]
	}
	return u
}

// stateChips turns a reported state into badges: one for machine-wide
// settings, one per state with its users for per-user settings.
func stateChips(ps policySetting, st *protocol.SettingState) []stateChip {
	if st == nil || st.NotApplicable != "" {
		return nil
	}
	word := func(set bool) string {
		if set {
			return ps.SetWord
		}
		return ps.UnsetWord
	}
	if ps.PerUser && len(st.Users) > 0 {
		var set, unset []string
		for _, u := range st.Users {
			if u.Set {
				set = append(set, shortUser(u.User))
			} else {
				unset = append(unset, shortUser(u.User))
			}
		}
		var out []stateChip
		if len(set) > 0 {
			out = append(out, stateChip{Word: ps.SetWord, Who: strings.Join(set, ", "), Set: true})
		}
		if len(unset) > 0 {
			out = append(out, stateChip{Word: ps.UnsetWord, Who: strings.Join(unset, ", ")})
		}
		return out
	}
	if st.Compliant == nil {
		return nil
	}
	return []stateChip{{Word: word(*st.Compliant), Set: *st.Compliant}}
}

// deviationText describes a state that differs from the policy's target.
func deviationText(ps policySetting, st *protocol.SettingState) string {
	if ps.PerUser && len(st.Users) > 0 {
		var who []string
		for _, u := range st.Users {
			if !u.Set {
				who = append(who, shortUser(u.User))
			}
		}
		return fmt.Sprintf("%s for %s", ps.UnsetWord, strings.Join(who, ", "))
	}
	if st.Value != "" && ps.PerUser {
		return st.Value // older agents
	}
	return ps.UnsetWord
}

// policyView is a row of the device's Policies tab.
type policyView struct {
	policySetting
	State     *protocol.SettingState // nil: the agent did not report it
	Chips     []stateChip
	Effective effectivePolicy
	Inherited effectivePolicy // what applies without the device's own choice
	Override  string          // the device's own mode, "" = inherit
	Status    string          // compliant* (only for managed settings)
	Waiting   bool            // enforced, the agent has not picked it up yet
	Pending   bool            // changed by the agent since the last start, not effective yet
}

// policyViews combines policies and the reported state for a device.
func policyViews(d *store.Device, all []store.Policy, diag *store.AgentDiagnostics, boot time.Time) []policyView {
	eff := effectivePolicies(all, d.AreaID, d.ID)
	inherited := effectivePolicies(all, d.AreaID, "")
	var out []policyView
	for _, p := range policyCatalog {
		if p.OS != d.OS {
			continue
		}
		v := policyView{policySetting: p, State: settingState(diag, p.Name), Effective: eff[p.Name], Inherited: inherited[p.Name]}
		v.Chips = stateChips(p, v.State)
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
			v.Pending = !p.Immediate && !v.State.ChangedAt.IsZero() && v.State.ChangedAt.After(boot)
		}
		out = append(out, v)
	}
	return out
}
