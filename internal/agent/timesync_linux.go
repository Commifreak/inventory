package agent

import (
	"context"

	"github.com/commifreak/inventory/internal/protocol"
)

// linuxTimeServices are the time synchronisation units checked, in order.
var linuxTimeServices = []string{"chrony.service", "chronyd.service", "systemd-timesyncd.service", "ntpsec.service", "ntp.service", "ntpd.service"}

// linuxTimeSync reports the time service and its configured servers.
// root relocates the configuration files for tests.
func linuxTimeSync(ctx context.Context, root string) *protocol.TimeSync {
	ts := &protocol.TimeSync{}
	unit, haveUnit := timeUnit{}, false
	if hasCmd("systemctl") {
		args := append([]string{"show", "-p", "Id,LoadState,ActiveState,UnitFileState"}, linuxTimeServices...)
		if out, err := runCmd(ctx, "systemctl", args...); err == nil {
			unit, haveUnit = pickTimeUnit(parseSystemctlShow(out))
		}
	}
	if haveUnit {
		ts.Service = timeServiceName(unit.id)
		active := unit.active == "active"
		ts.Enabled = &active
		switch ts.Service {
		case "chrony":
			chronyServers(root, ts)
		case "ntpd", "ntpsec":
			ntpdServers(root, ts)
		case "systemd-timesyncd":
			// Only ask the running service: a D-Bus call could start it.
			ok := false
			if active && hasCmd("timedatectl") {
				if out, err := runCmd(ctx, "timedatectl", "show-timesync", "--all"); err == nil {
					ok = parseTimesyncShow(out, ts)
				}
			}
			if !ok {
				timesyncdConfServers(root, ts)
			}
		}
		return ts
	}
	// No systemd: look at the configuration files.
	switch {
	case chronyServers(root, ts):
		ts.Service = "chrony"
	case ntpdServers(root, ts):
		ts.Service = "ntpd"
	default:
		return nil
	}
	return ts
}
