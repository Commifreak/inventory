package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxDisplays(t *testing.T) {
	sys := t.TempDir()
	mk := func(name, status string, edid []byte) {
		dir := filepath.Join(sys, "class/drm", name)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "status"), []byte(status+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "edid"), edid, 0o644)
	}
	panel := edidBlock("BOE", 0, 7, 32, 0x80, 31, 17, [4][]byte{timing(13850, 1920, 160, 1080, 31, 309, 174), text(0xfe, "NV140FHM-N4V"), nil, nil}, 0)
	monitor := edidBlock("DEL", 0, 18, 34, 0x80|0x02, 60, 34, [4][]byte{timing(53325, 3840, 160, 2160, 62, 597, 336), text(0xfc, "DELL U2723QE"), nil, nil}, 0)
	mk("card1-eDP-1", "connected", panel)
	mk("card1-DP-1", "connected", monitor) // EDID says HDMI (adapter), the connector is DisplayPort
	mk("card1-HDMI-A-1", "disconnected", nil)
	mk("card1-VGA-1", "connected", nil) // server graphics without a display
	mk("card1-Writeback-1", "connected", nil)
	mk("card0-Virtual-1", "connected", nil)
	_ = os.MkdirAll(filepath.Join(sys, "class/drm/card1"), 0o755) // the card itself
	got := linuxDisplays(sys)
	if len(got) != 2 {
		t.Fatalf("displays: %+v", got)
	}
	if d := got[0]; d.Connection != "DisplayPort" || d.Name != "DELL U2723QE" || d.BuiltIn {
		t.Errorf("monitor: %+v", d)
	}
	if d := got[1]; d.Connection != "internal" || !d.BuiltIn || d.Panel != "NV140FHM-N4V" {
		t.Errorf("panel: %+v", d)
	}
}
