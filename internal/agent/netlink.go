package agent

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// setLinkSpeed stores the negotiated speed of a network connection; the send
// rate is kept only where it differs (Wi-Fi). Unknown speeds are 0.
func setLinkSpeed(a *protocol.NetAdapter, rxMbps, txMbps int) {
	if rxMbps == 0 {
		rxMbps = txMbps
	}
	a.LinkMbps, a.LinkTxMbps = rxMbps, 0
	if txMbps != rxMbps {
		a.LinkTxMbps = txMbps
	}
}

// bpsToMbps converts the speed Windows reports; all bits set means unknown.
func bpsToMbps(bps uint64) int {
	if bps == math.MaxUint64 {
		return 0
	}
	return int((bps + 500_000) / 1_000_000)
}

// sysfsLinkSpeed reads the speed of a wired Linux adapter in Mbps. Without a
// link (or for virtual adapters) the file holds -1 or cannot be read.
func sysfsLinkSpeed(sys, name string) int {
	b, err := os.ReadFile(filepath.Join(sys, "class/net", name, "speed"))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 0 || n >= math.MaxInt32 {
		return 0
	}
	return n
}

var iwBitrate = regexp.MustCompile(`(?m)^\s*(rx|tx) bitrate:\s*([\d.]+) MBit/s`)

// parseIwLink reads the current rates from `iw dev <name> link`.
func parseIwLink(out string) (rx, tx int) {
	for _, m := range iwBitrate.FindAllStringSubmatch(out, -1) {
		f, _ := strconv.ParseFloat(m[2], 64)
		if m[1] == "rx" {
			rx = int(math.Round(f))
		} else {
			tx = int(math.Round(f))
		}
	}
	return rx, tx
}

// linuxLinkSpeed fills the speed of one adapter. Wi-Fi drivers have no speed
// in sysfs; their rates come from iw if it is installed.
func linuxLinkSpeed(ctx context.Context, sys string, a *protocol.NetAdapter) {
	if !a.Up {
		return
	}
	if a.Wireless {
		if hasCmd("iw") {
			if out, err := runCmd(ctx, "iw", "dev", a.Name, "link"); err == nil {
				rx, tx := parseIwLink(out)
				setLinkSpeed(a, rx, tx)
			}
		}
		return
	}
	n := sysfsLinkSpeed(sys, a.Name)
	setLinkSpeed(a, n, n)
}

var (
	ifconfigIface = regexp.MustCompile(`^(\S+?): flags=`)
	ifconfigMedia = regexp.MustCompile(`(?i)^\s*media:.*?\b(\d+)(G?)base`)
)

// parseIfconfigSpeeds reads the wired speeds from macOS' ifconfig ("media:
// autoselect (1000baseT <full-duplex>)"), keyed by interface.
func parseIfconfigSpeeds(out string) map[string]int {
	speeds := map[string]int{}
	name := ""
	for _, l := range strings.Split(out, "\n") {
		if m := ifconfigIface.FindStringSubmatch(l); m != nil {
			name = m[1]
			continue
		}
		if m := ifconfigMedia.FindStringSubmatch(l); m != nil && name != "" {
			n, _ := strconv.Atoi(m[1])
			if m[2] != "" {
				n *= 1000
			}
			speeds[name] = n
		}
	}
	return speeds
}
