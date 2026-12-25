package agent

import (
	"context"
	"net"

	"github.com/commifreak/inventory/internal/protocol"
)

// interfaceLink returns the type and speed of a network interface.
func interfaceLink(ctx context.Context, ifc net.Interface) (wireless bool, mbps int) {
	a := protocol.NetAdapter{Name: ifc.Name, Up: true, Wireless: fileExists("/sys/class/net/" + ifc.Name + "/wireless")}
	linuxLinkSpeed(ctx, "/sys", &a)
	return a.Wireless, a.LinkMbps
}
