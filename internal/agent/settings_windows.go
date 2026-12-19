package agent

import (
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/commifreak/inventory/internal/protocol"
)

// platformSettings reads the enforceable settings and sets those in enforce
// that are not at their target value. It returns the names it changed.
func platformSettings(enforce map[string]bool) ([]protocol.SettingState, []string) {
	var states []protocol.SettingState
	var changed []string
	for _, f := range []func(bool) (protocol.SettingState, bool){fastStartupSetting,
		explorerThisPCSetting, fileExtensionsSetting, hiddenFilesSetting, contextMenuSetting,
		batteryPercentSetting, startMobileDeviceSetting, startWebSearchSetting} {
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
	// Only when it is on: with hibernation disabled fast startup is already
	// off, and setting the value would count as a re-application.
	if enforce && hiberboot == 1 && (!hok || hibernate != 0) {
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

// contextMenuCLSIDs are the Windows 11 context menu handlers. An empty
// InprocServer32 default value in the user's classes makes Explorer fall
// back to the full menu; it takes effect when Explorer restarts (sign-in).
// The second one is reported to be needed since the November 2026 update
// (KB5132061; community reports, not confirmed on our clients – a 26H2
// client with the December update works with the first one alone). So the
// state follows the first key, and enforcing sets both (harmless if unused).
var contextMenuCLSIDs = []string{`{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}`, `{51668040-5e31-4023-bbe3-149163bd80f1}`}

// windowsBuild returns the build number of Windows (0 if unknown).
func windowsBuild() int {
	b, _ := strconv.Atoi(regString(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "CurrentBuildNumber"))
	return b
}

// perUser reads (and with enforce sets) a setting in the registry hive of
// every signed-in user: HKEY_USERS\<SID> or, with classes, <SID>_Classes.
// Users who are not signed in get it when they sign in and the agent checks
// again. isSet reports whether the user's hive has the target value, set
// writes it.
func perUser(st *protocol.SettingState, enforce, classes bool, target, other string,
	isSet func(hive string) bool, set func(hive string) error) bool {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		st.Error = "cannot read the user profiles: " + err.Error()
		return false
	}
	names, _ := k.ReadSubKeyNames(-1)
	k.Close()
	users := map[string]bool{}
	changed := false
	var errs []string
	for _, n := range names {
		sid, isClasses := strings.CutSuffix(n, "_Classes")
		if isClasses != classes || (!strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, "S-1-12-1-")) {
			continue
		}
		ok := isSet(n)
		user := sidName(sid)
		if enforce && !ok {
			if err := set(n); err != nil {
				errs = append(errs, user+": "+err.Error())
			} else {
				ok, changed = true, true
			}
		}
		users[user] = ok
	}
	st.Value, st.Compliant = userSummary(users, target, other)
	st.Users = settingUsers(users)
	if len(errs) > 0 {
		st.Error = "cannot change the setting for " + strings.Join(errs, "; ")
	}
	return changed
}

// contextMenuSetting: the full menu for every signed-in user, in the user's
// classes hive.
func contextMenuSetting(enforce bool) (protocol.SettingState, bool) {
	st := protocol.SettingState{Name: protocol.SettingFullContextMenu}
	if b := windowsBuild(); b > 0 && b < 22000 {
		st.NotApplicable = "Windows 10 always shows the full menu"
		return st, false
	}
	path := func(hive, clsid string) string { return hive + `\CLSID\` + clsid + `\InprocServer32` }
	changed := perUser(&st, enforce, true, "full menu", "Windows 11 menu",
		func(hive string) bool {
			if !contextMenuFull(path(hive, contextMenuCLSIDs[0])) {
				return false
			}
			// Enforced and already full: add the newer key if it is missing
			// (no change of the reported state).
			if enforce && !contextMenuFull(path(hive, contextMenuCLSIDs[1])) {
				_ = setContextMenuFull(path(hive, contextMenuCLSIDs[1]))
			}
			return true
		},
		func(hive string) error {
			for _, c := range contextMenuCLSIDs {
				if err := setContextMenuFull(path(hive, c)); err != nil {
					return err
				}
			}
			return nil
		})
	return st, changed
}

// batteryPercentSetting: Windows 11 24H2 and later can show the battery
// percentage next to the taskbar icon (Settings → Power & battery); the
// toggle is the per-user value IsBatteryPercentageEnabled. The taskbar picks
// it up right away (seen on 24H2).
func batteryPercentSetting(enforce bool) (protocol.SettingState, bool) {
	const key, value = explorerAdvanced, "IsBatteryPercentageEnabled"
	st := protocol.SettingState{Name: protocol.SettingBatteryPercent}
	if b := windowsBuild(); b > 0 && b < 26100 {
		st.NotApplicable = "needs Windows 11 24H2 or later"
		return st, false
	}
	if !hasBattery() {
		st.NotApplicable = "the device has no battery"
		return st, false
	}
	changed := perUser(&st, enforce, false, "percentage shown", "percentage hidden",
		func(hive string) bool { v, ok := regDWord(registry.USERS, hive+key, value); return ok && v == 1 },
		func(hive string) error { return regCreateDWord(registry.USERS, hive+key, value, 1) })
	return st, changed
}

// startMobileDeviceSetting: the Start menu shows the linked phone (Phone
// Link) unless the per-user value IsEnabled of its Start companion is 0
// (Settings → Personalization → Start → Show mobile device in Start).
func startMobileDeviceSetting(enforce bool) (protocol.SettingState, bool) {
	const key, value = `\Software\Microsoft\Windows\CurrentVersion\Start\Companions\Microsoft.YourPhone_8wekyb3d8bbwe`, "IsEnabled"
	st := protocol.SettingState{Name: protocol.SettingStartMobileDeviceOff}
	if b := windowsBuild(); b > 0 && b < 22000 {
		st.NotApplicable = "Windows 10 has no mobile device panel in Start"
		return st, false
	}
	// The panel comes with Phone Link, which e.g. LTSC editions lack.
	if installed, known := phoneLinkInstalled(); known && !installed {
		st.NotApplicable = "Phone Link is not installed, so Start has no mobile device panel"
		return st, false
	}
	changed := perUser(&st, enforce, false, "panel hidden", "panel shown",
		func(hive string) bool { v, ok := regDWord(registry.USERS, hive+key, value); return ok && v == 0 },
		func(hive string) error { return regCreateDWord(registry.USERS, hive+key, value, 0) })
	return st, changed
}

const explorerAdvanced = `\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced`

// userDWord is a per-user setting that is on when the DWORD value under key
// (relative to the user's hive) equals target; enforce writes target.
func userDWord(st *protocol.SettingState, enforce bool, key, value string, target uint32, on, off string) bool {
	return perUser(st, enforce, false, on, off,
		func(hive string) bool {
			v, ok := regDWord(registry.USERS, hive+key, value)
			return ok && v == uint64(target)
		},
		func(hive string) error { return regCreateDWord(registry.USERS, hive+key, value, target) })
}

// fileExtensionsSetting: Explorer → View → File name extensions
// (HideFileExt, absent = hidden).
func fileExtensionsSetting(enforce bool) (protocol.SettingState, bool) {
	st := protocol.SettingState{Name: protocol.SettingShowFileExtensions}
	ch := userDWord(&st, enforce, explorerAdvanced, "HideFileExt", 0, "extensions shown", "extensions hidden")
	return st, ch
}

// hiddenFilesSetting: Explorer → View → Hidden items (Hidden: 1 shown,
// 2 or absent hidden). Protected system files (ShowSuperHidden) stay hidden.
func hiddenFilesSetting(enforce bool) (protocol.SettingState, bool) {
	st := protocol.SettingState{Name: protocol.SettingShowHiddenFiles}
	ch := userDWord(&st, enforce, explorerAdvanced, "Hidden", 1, "hidden files shown", "hidden files hidden")
	return st, ch
}

// explorerThisPCSetting: Explorer options → "Open File Explorer to"
// (LaunchTo: 1 This PC, 2 or absent Home/Quick access, 3 Downloads).
func explorerThisPCSetting(enforce bool) (protocol.SettingState, bool) {
	st := protocol.SettingState{Name: protocol.SettingExplorerThisPC}
	ch := userDWord(&st, enforce, explorerAdvanced, "LaunchTo", 1, "opens This PC", "opens Home")
	return st, ch
}

// Web results of the Start/taskbar search are off when either switch says so:
// the documented user policy "Turn off display of recent search entries in
// the File Explorer search box" (DisableSearchBoxSuggestions = 1) or the
// Settings toggle "Allow web search apps to show results" of the search
// rebuilt with the December 2026 update (IsGlobalWebSearchProviderToggleEnabled
// = 0 under SearchSettings; absent = on). Enforcing sets both.
const (
	webSearchPolicyKey   = `\Software\Policies\Microsoft\Windows\Explorer`
	webSearchSettingsKey = `\Software\Microsoft\Windows\CurrentVersion\SearchSettings`
)

func startWebSearchSetting(enforce bool) (protocol.SettingState, bool) {
	st := protocol.SettingState{Name: protocol.SettingStartWebSearchOff}
	policyOff := func(hive string) bool {
		v, ok := regDWord(registry.USERS, hive+webSearchPolicyKey, "DisableSearchBoxSuggestions")
		return ok && v == 1
	}
	toggleOff := func(hive string) bool {
		v, ok := regDWord(registry.USERS, hive+webSearchSettingsKey, "IsGlobalWebSearchProviderToggleEnabled")
		return ok && v == 0
	}
	setBoth := func(hive string) error {
		if err := regCreateDWord(registry.USERS, hive+webSearchPolicyKey, "DisableSearchBoxSuggestions", 1); err != nil {
			return err
		}
		return regCreateDWord(registry.USERS, hive+webSearchSettingsKey, "IsGlobalWebSearchProviderToggleEnabled", 0)
	}
	ch := perUser(&st, enforce, false, "web search off", "web search on",
		func(hive string) bool {
			p, t := policyOff(hive), toggleOff(hive)
			// Enforced and already off one way: add the other switch
			// (no change of the reported state).
			if enforce && p != t {
				_ = setBoth(hive)
			}
			return p || t
		}, setBoth)
	return st, ch
}

// phoneLinkInstalled looks for the Phone Link app package (Microsoft.YourPhone)
// in the machine's package lists. known is false when none of them could be
// read – then the setting is treated as applicable.
func phoneLinkInstalled() (installed, known bool) {
	for _, path := range []string{
		`SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications`,
	} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			continue
		}
		known = true
		for _, n := range names {
			if strings.HasPrefix(strings.ToLower(n), "microsoft.yourphone_") {
				return true, true
			}
		}
	}
	return false, known
}

// hasBattery asks GetSystemPowerStatus; BatteryFlag 128 = no system battery.
func hasBattery() bool {
	var ps struct {
		ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag byte
		BatteryLifeTime, BatteryFullLifeTime                            uint32
	}
	r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus").Call(uintptr(unsafe.Pointer(&ps)))
	return r != 0 && ps.BatteryFlag != 128 && ps.BatteryFlag != 255
}

func regCreateDWord(root registry.Key, path, name string, v uint32) error {
	k, _, err := registry.CreateKey(root, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, v)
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
