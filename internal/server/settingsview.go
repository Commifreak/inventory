package server

import (
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// enforceOption describes a Windows setting the agents can enforce.
type enforceOption struct {
	Name  string
	Label string
	Tip   string
	Note  string // when a change takes effect
}

var enforceOptions = []enforceOption{
	{protocol.SettingFastStartupOff, "Turn off fast startup",
		"With fast startup, Shut down hibernates the Windows kernel instead of ending it: drivers and pending updates are not started fresh and Windows does not measure the boot. Turned off, Shut down really shuts down and the next power on is a cold boot. Restart is not affected either way.",
		"Takes effect at the next shutdown."},
	{protocol.SettingFullContextMenu, "Full right-click menu (Windows 11)",
		"Windows 11 shows a shortened right-click menu in Explorer and hides the rest behind \"Show more options\". The agent sets a registry value for every signed-in user so the full menu shows right away. Not an official Microsoft setting – a feature update may stop it from working. Windows 10 always shows the full menu.",
		"Takes effect when the user signs in again (or Explorer restarts)."},
	{protocol.SettingBatteryPercent, "Show the battery percentage (Windows 11)",
		"Shows the charge in percent next to the battery icon in the taskbar (Settings → Power & battery, Windows 11 24H2 and later). The agent sets it for every signed-in user. Devices without a battery are not affected.",
		"Takes effect when the user signs in again (or Explorer restarts)."},
	{protocol.SettingStartMobileDeviceOff, "Hide the mobile device panel in Start (Windows 11)",
		"Windows 11 shows a linked phone (Phone Link) in the Start menu. The agent turns off \"Show mobile device in Start\" (Settings → Personalization → Start) for every signed-in user.",
		"Takes effect when the user signs in again."},
}

func enforceOptionByName(name string) (enforceOption, bool) {
	for _, o := range enforceOptions {
		if o.Name == name {
			return o, true
		}
	}
	return enforceOption{}, false
}

// settingView is a row of the device's Windows settings tab.
type settingView struct {
	enforceOption
	State      *protocol.SettingState // nil: the agent did not report it
	AreaPolicy bool                   // the device's area enforces it
	Waiting    bool                   // enforced by the area, the agent has not picked it up yet
	Pending    bool                   // changed by the agent since the last start
}

// settingViews combines the area's policy with the state the agent reported.
func settingViews(area *store.Area, diag *store.AgentDiagnostics, boot time.Time) []settingView {
	var out []settingView
	for _, o := range enforceOptions {
		v := settingView{enforceOption: o}
		if area != nil {
			for _, n := range area.Enforce {
				v.AreaPolicy = v.AreaPolicy || n == o.Name
			}
		}
		if diag != nil {
			for i := range diag.Data.Settings {
				if st := &diag.Data.Settings[i]; st.Name == o.Name {
					v.State = st
				}
			}
		}
		if v.State != nil {
			v.Waiting = v.AreaPolicy && !v.State.Enforced && v.State.NotApplicable == ""
			v.Pending = !v.State.ChangedAt.IsZero() && v.State.ChangedAt.After(boot)
		}
		out = append(out, v)
	}
	return out
}
