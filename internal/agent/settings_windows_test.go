package agent

import (
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/commifreak/inventory/internal/protocol"
)

// TestEnforceSettings changes the machine, so it only runs on the CI's
// throwaway Windows VM; it restores the previous values afterwards.
func TestEnforceSettings(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("changes system settings; runs only on the CI VM")
	}
	const power = `SYSTEM\CurrentControlSet\Control\Session Manager\Power`
	if v, ok := regDWord(registry.LOCAL_MACHINE, power, "HiberbootEnabled"); ok {
		t.Cleanup(func() { _ = regSetDWord(registry.LOCAL_MACHINE, power, "HiberbootEnabled", uint32(v)) })
	}
	_ = regSetDWord(registry.LOCAL_MACHINE, power, "HiberbootEnabled", 1)
	k, _ := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	names, _ := k.ReadSubKeyNames(-1)
	k.Close()
	// Per-user values: restore the previous value (or remove it) afterwards.
	userValues := [][2]string{
		{`\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced`, "IsBatteryPercentageEnabled"},
		{`\Software\Microsoft\Windows\CurrentVersion\Start\Companions\Microsoft.YourPhone_8wekyb3d8bbwe`, "IsEnabled"},
		{explorerAdvanced, "HideFileExt"},
		{explorerAdvanced, "Hidden"},
		{explorerAdvanced, "LaunchTo"},
		{webSearchPolicyKey, "DisableSearchBoxSuggestions"},
		{webSearchSettingsKey, "IsGlobalWebSearchProviderToggleEnabled"},
	}
	for _, n := range names {
		if strings.HasPrefix(n, "S-1-5-21-") && !strings.HasSuffix(n, "_Classes") {
			for _, uv := range userValues {
				key := n + uv[0]
				if v, ok := regDWord(registry.USERS, key, uv[1]); ok {
					t.Cleanup(func() { _ = regCreateDWord(registry.USERS, key, uv[1], uint32(v)) })
				} else {
					t.Cleanup(func() {
						if k, err := registry.OpenKey(registry.USERS, key, registry.SET_VALUE); err == nil {
							_ = k.DeleteValue(uv[1])
							k.Close()
						}
					})
				}
			}
		}
		if !strings.HasSuffix(n, "_Classes") {
			continue
		}
		for _, c := range contextMenuCLSIDs {
			path := n + `\CLSID\` + c
			if ek, err := registry.OpenKey(registry.USERS, path, registry.QUERY_VALUE); err == nil {
				ek.Close()
				continue // existed before: leave it
			}
			t.Cleanup(func() {
				_ = registry.DeleteKey(registry.USERS, path+`\InprocServer32`)
				_ = registry.DeleteKey(registry.USERS, path)
			})
		}
	}

	before := ReadSettings()
	t.Logf("before: %+v", before)
	all := map[string]bool{}
	for _, n := range protocol.EnforceableSettings {
		all[n] = true
	}
	states, changed := platformSettings(all)
	t.Logf("enforced: %+v, changed %v", states, changed)
	// With hibernation disabled fast startup is already off: nothing to set.
	if h, ok := regDWord(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Power`, "HibernateEnabled"); ok && h == 0 && slices.Contains(changed, protocol.SettingFastStartupOff) {
		t.Error("fast startup set although hibernation is disabled")
	}
	after := ReadSettings()
	t.Logf("after: %+v", after)
	for _, st := range after {
		if st.Error != "" {
			t.Errorf("%s: %s", st.Name, st.Error)
		}
		if st.NotApplicable == "" && st.Compliant != nil && !*st.Compliant {
			t.Errorf("%s not enforced: %s", st.Name, st.Value)
		}
	}
	if after[0].Value != "fast startup off" && after[0].Value != "fast startup off (hibernation is disabled)" {
		t.Errorf("fast startup: %q", after[0].Value)
	}
	if len(after) != len(protocol.EnforceableSettings) {
		t.Errorf("%d settings reported", len(after))
	}
	if _, again := platformSettings(all); len(again) != 0 {
		t.Errorf("changed again: %v", again)
	}
}
