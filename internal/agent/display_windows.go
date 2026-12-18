package agent

import (
	"regexp"
	"strings"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows/registry"

	"github.com/commifreak/inventory/internal/protocol"
)

type wmiMonitorConnection struct {
	InstanceName          string
	Active                bool
	VideoOutputTechnology uint32
}

// videoOutput maps D3DKMDT_VIDEO_OUTPUT_TECHNOLOGY to the connection shown
// in the UI; builtIn is true for panels.
func videoOutput(t uint32) (name string, builtIn bool) {
	switch t {
	case 0:
		return "VGA", false
	case 4:
		return "DVI", false
	case 5:
		return "HDMI", false
	case 6, 11, 13, 0x80000000:
		return "internal", true // LVDS, embedded DisplayPort/UDI, internal
	case 10:
		return "DisplayPort", false
	case 12:
		return "UDI", false
	case 15:
		return "Miracast", false
	case 16:
		return "indirect (USB/dock)", false
	case 1, 2, 3, 8, 9, 14:
		return "analog TV", false
	}
	return "", false
}

var monitorInstanceSuffix = regexp.MustCompile(`_\d+$`)

// windowsDisplays lists the active monitors (WMI) with the EDID Windows
// keeps under the monitor's device key.
func windowsDisplays() ([]protocol.Display, error) {
	var conns []wmiMonitorConnection
	if err := wmi.QueryNamespace("SELECT InstanceName, Active, VideoOutputTechnology FROM WmiMonitorConnectionParams", &conns, `root\WMI`); err != nil {
		// Machines without a monitor driver (VMs, servers) do not support the class.
		if s := strings.ToLower(err.Error()); strings.Contains(s, "not supported") || strings.Contains(s, "0x8004100c") {
			return nil, nil
		}
		return nil, err
	}
	var out []protocol.Display
	for _, c := range conns {
		if !c.Active {
			continue
		}
		var d protocol.Display
		// InstanceName "DISPLAY\DELA0F1\5&1e1d5a2c&0&UID4353_0" → Enum\DISPLAY\…\Device Parameters
		path := `SYSTEM\CurrentControlSet\Enum\` + monitorInstanceSuffix.ReplaceAllString(c.InstanceName, "") + `\Device Parameters`
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE); err == nil {
			if raw, _, err := k.GetBinaryValue("EDID"); err == nil {
				d, _ = parseEDID(raw)
			}
			k.Close()
		}
		if name, builtIn := videoOutput(c.VideoOutputTechnology); name != "" {
			d.Connection, d.BuiltIn = name, builtIn
		}
		out = append(out, d)
	}
	return out, nil
}
