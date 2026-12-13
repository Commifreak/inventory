package agent

import (
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/commifreak/inventory/internal/protocol"
)

// platformSettings reads the enforceable settings and sets those in enforce
// that are not at their target value. It returns the names it changed.
func platformSettings(enforce map[string]bool) ([]protocol.SettingState, []string) {
	var states []protocol.SettingState
	var changed []string
	for _, f := range []func(bool) (protocol.SettingState, bool){fastStartupSetting, contextMenuSetting} {
		st, ch := f(false)
		if enforce[st.Name] {
			st, ch = f(true)
		}
		states = append(states, st)
		if ch {
			changed = append(changed, st.Name)
		}
	}
	return states, changed
}

// fastStartupSetting: fast startup (hybrid shutdown) is on when
// HiberbootEnabled is 1 and hibernation is not disabled. Turning it off
// takes effect at the next shutdown.
func fastStartupSetting(enforce bool) (protocol.SettingState, bool) {
	const power = `SYSTEM\CurrentControlSet\Control\Session Manager\Power`
	st := protocol.SettingState{Name: protocol.SettingFastStartupOff}
	hiberboot, _ := regDWord(registry.LOCAL_MACHINE, power, "HiberbootEnabled")
	hibernate, hok := regDWord(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Power`, "HibernateEnabled")
	changed := false
	if enforce && hiberboot != 0 {
		if err := regSetDWord(registry.LOCAL_MACHINE, power, "HiberbootEnabled", 0); err != nil {
			st.Error = "cannot turn off fast startup: " + err.Error()
		} else {
			hiberboot, changed = 0, true
		}
	}
	on := hiberboot == 1 && (!hok || hibernate != 0)
	switch {
	case on:
		st.Value = "fast startup on"
	case hiberboot == 1:
		st.Value = "fast startup off (hibernation is disabled)"
	default:
		st.Value = "fast startup off"
	}
	st.Compliant = ptrTo(!on)
	return st, changed
}

// contextMenuCLSID is the Windows 11 context menu handler. An empty
// InprocServer32 default value in the user's classes makes Explorer fall
// back to the full menu; it takes effect when Explorer restarts (sign-in).
const contextMenuCLSID = `{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}`

// contextMenuSetting reads and sets the menu in the classes hive of every
// signed-in user (HKEY_USERS\<SID>_Classes); users who are not signed in get
// it when they sign in and the agent checks again.
func contextMenuSetting(enforce bool) (protocol.SettingState, bool) {
	st := protocol.SettingState{Name: protocol.SettingFullContextMenu}
	build, _ := strconv.Atoi(regString(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "CurrentBuildNumber"))
	if build > 0 && build < 22000 {
		st.NotApplicable = "Windows 10 always shows the full menu"
		return st, false
	}
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		st.Error = "cannot read the user profiles: " + err.Error()
		return st, false
	}
	names, _ := k.ReadSubKeyNames(-1)
	k.Close()
	users := map[string]bool{}
	changed := false
	var errs []string
	for _, n := range names {
		sid, ok := strings.CutSuffix(n, "_Classes")
		if !ok || (!strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, "S-1-12-1-")) {
			continue
		}
		path := n + `\CLSID\` + contextMenuCLSID + `\InprocServer32`
		full := contextMenuFull(path)
		user := sidName(sid)
		if enforce && !full {
			if err := setContextMenuFull(path); err != nil {
				errs = append(errs, user+": "+err.Error())
			} else {
				full, changed = true, true
			}
		}
		users[user] = full
	}
	st.Value, st.Compliant = contextMenuSummary(users)
	if len(errs) > 0 {
		st.Error = "cannot set the full menu for " + strings.Join(errs, "; ")
	}
	return st, changed
}

func contextMenuFull(path string) bool {
	k, err := registry.OpenKey(registry.USERS, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue("")
	return err == nil && v == ""
}

func setContextMenuFull(path string) error {
	k, _, err := registry.CreateKey(registry.USERS, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("", "")
}

func regSetDWord(root registry.Key, path, name string, v uint32) error {
	k, err := registry.OpenKey(root, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, v)
}
