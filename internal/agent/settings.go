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

// userSummary describes which signed-in users have a per-user setting at its
// target value (target) and which not (other). Compliant is nil when nobody
// is signed in.
func userSummary(users map[string]bool, target, other string) (string, *bool) {
	if len(users) == 0 {
		return "no user signed in", nil
	}
	var ok, not []string
	for u, v := range users {
		if v {
			ok = append(ok, u)
		} else {
			not = append(not, u)
		}
	}
	slices.Sort(ok)
	slices.Sort(not)
	var parts []string
	if len(ok) > 0 {
		parts = append(parts, target+": "+strings.Join(ok, ", "))
	}
	if len(not) > 0 {
		parts = append(parts, other+": "+strings.Join(not, ", "))
	}
	return strings.Join(parts, " · "), ptrTo(len(not) == 0)
}

// settingUsers lists the users of a per-user setting, sorted by name.
func settingUsers(users map[string]bool) []protocol.SettingUser {
	out := make([]protocol.SettingUser, 0, len(users))
	for u, set := range users {
		out = append(out, protocol.SettingUser{User: u, Set: set})
	}
	slices.SortFunc(out, func(a, b protocol.SettingUser) int { return strings.Compare(a.User, b.User) })
	return out
}

// ReadSettings returns the state of the enforceable settings without
// changing anything ("inventory-agent settings").
func ReadSettings() []protocol.SettingState {
	states, _ := platformSettings(nil)
	return states
}
