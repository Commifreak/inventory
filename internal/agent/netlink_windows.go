package agent

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

type linkSpeed struct{ rx, tx int }

// windowsLinkSpeeds returns the speeds of all connected adapters in Mbps by
// interface index (the values of the Windows network settings).
func windowsLinkSpeeds() (map[uint32]linkSpeed, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 << 10)
	for range 5 { // the list may grow between two calls
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out := map[uint32]linkSpeed{}
		for a := first; a != nil; a = a.Next {
			if a.OperStatus == windows.IfOperStatusUp {
				out[a.IfIndex] = linkSpeed{rx: bpsToMbps(a.ReceiveLinkSpeed), tx: bpsToMbps(a.TransmitLinkSpeed)}
			}
		}
		return out, nil
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}
