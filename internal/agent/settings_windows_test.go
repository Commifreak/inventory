package agent

import (
	"os"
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
	for _, n := range names {
		if !strings.HasSuffix(n, "_Classes") {
			continue
		}
		path := n + `\CLSID\` + contextMenuCLSID
		if ek, err := registry.OpenKey(registry.USERS, path, registry.QUERY_VALUE); err == nil {
			ek.Close()
			continue // existed before: leave it
		}
		t.Cleanup(func() {
			_ = registry.DeleteKey(registry.USERS, path+`\InprocServer32`)
			_ = registry.DeleteKey(registry.USERS, path)
		})
	}

	before := ReadSettings()
	t.Logf("before: %+v", before)
	states, changed := platformSettings(map[string]bool{protocol.SettingFastStartupOff: true, protocol.SettingFullContextMenu: true})
	t.Logf("enforced: %+v, changed %v", states, changed)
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
	if _, again := platformSettings(map[string]bool{protocol.SettingFastStartupOff: true, protocol.SettingFullContextMenu: true}); len(again) != 0 {
		t.Errorf("changed again: %v", again)
	}
}
