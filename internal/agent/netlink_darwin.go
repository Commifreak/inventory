package agent

import (
	"context"
	"net"
)

// interfaceLink returns the type and speed of a network interface; Wi-Fi is
// not told apart on macOS.
func interfaceLink(ctx context.Context, ifc net.Interface) (wireless bool, mbps int) {
	out, err := runCmd(ctx, "ifconfig", ifc.Name)
	if err != nil {
		return false, 0
	}
	return false, parseIfconfigSpeeds(out)[ifc.Name]
}
