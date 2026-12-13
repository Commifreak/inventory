package agent

import (
	"slices"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// settingsState keeps the settings the server enforces for the device's area
// at their target value and returns the state of all settings the agent
// knows. Settings that are not enforced are only read, never changed back.
func (a *Agent) settingsState() []protocol.SettingState {
	enforce := map[string]bool{}
	for _, n := range a.config().Enforce {
		enforce[n] = true
	}
	states, changed := platformSettings(enforce)
	now := time.Now()
	for _, n := range changed {
		if a.state.SettingsChanged == nil {
			a.state.SettingsChanged = map[string]time.Time{}
		}
		a.state.SettingsChanged[n] = now
		a.log.Info("enforced setting", "setting", n)
	}
	if len(changed) > 0 {
		_ = SaveState(a.state)
	}
	for i := range states {
		st := &states[i]
		st.Enforced = enforce[st.Name] && st.NotApplicable == ""
		st.ChangedAt = a.state.SettingsChanged[st.Name]
	}
	return states
}

// contextMenuSummary describes which signed-in users have the full context
// menu (Windows 11). Compliant is nil when nobody is signed in.
func contextMenuSummary(users map[string]bool) (string, *bool) {
	if len(users) == 0 {
		return "no user signed in", nil
	}
	var full, short []string
	for u, ok := range users {
		if ok {
			full = append(full, u)
		} else {
			short = append(short, u)
		}
	}
	slices.Sort(full)
	slices.Sort(short)
	var parts []string
	if len(full) > 0 {
		parts = append(parts, "full menu: "+strings.Join(full, ", "))
	}
	if len(short) > 0 {
		parts = append(parts, "Windows 11 menu: "+strings.Join(short, ", "))
	}
	return strings.Join(parts, " · "), ptrTo(len(short) == 0)
}

// ReadSettings returns the state of the enforceable settings without
// changing anything ("inventory-agent settings").
func ReadSettings() []protocol.SettingState {
	states, _ := platformSettings(nil)
	return states
}
