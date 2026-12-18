package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// Graphics adapter helpers shared by the OS collectors.

// nvidiaPackageVersion derives NVIDIA's driver version from the Windows
// driver version: 32.0.15.6094 → 560.94 (the last five digits).
func nvidiaPackageVersion(winVersion string) string {
	p := strings.Split(winVersion, ".")
	if len(p) != 4 {
		return ""
	}
	digits := p[2] + p[3]
	if len(digits) < 5 {
		return ""
	}
	digits = digits[len(digits)-5:]
	if _, err := strconv.Atoi(digits); err != nil {
		return ""
	}
	return strings.TrimLeft(digits[:3], "0") + "." + digits[3:]
}

// parseNvidiaSMI reads "nvidia-smi --query-gpu=pci.bus_id,memory.total,
// driver_version --format=csv,noheader,nounits" into PCI address (lower
// case, 4-digit domain) → VRAM bytes and driver version.
func parseNvidiaSMI(out string) map[string]struct {
	VRAM    uint64
	Version string
} {
	res := map[string]struct {
		VRAM    uint64
		Version string
	}{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, ",")
		if len(f) < 3 {
			continue
		}
		addr := strings.ToLower(strings.TrimSpace(f[0]))
		if i := strings.Index(addr, ":"); i > 4 { // 00000000:01:00.0
			addr = addr[i-4:]
		}
		mib, _ := strconv.ParseUint(strings.TrimSpace(f[1]), 10, 64)
		res[addr] = struct {
			VRAM    uint64
			Version string
		}{mib << 20, strings.TrimSpace(f[2])}
	}
	return res
}

// parseSPDisplays reads "system_profiler SPDisplaysDataType -json" (macOS).
func parseSPDisplays(out string) []protocol.GPU {
	var r struct {
		Items []map[string]any `json:"SPDisplaysDataType"`
	}
	if json.Unmarshal([]byte(out), &r) != nil {
		return nil
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
	var gpus []protocol.GPU
	for _, it := range r.Items {
		name := str(it, "sppci_model")
		if name == "" {
			continue
		}
		g := protocol.GPU{Name: name, Vendor: strings.TrimPrefix(str(it, "spdisplays_vendor"), "sppci_vendor_"), Location: str(it, "sppci_bus")}
		for _, k := range []string{"spdisplays_vram", "spdisplays_vram_shared"} {
			if v := parseSizeText(str(it, k)); v > 0 {
				g.VRAMBytes = v
				break
			}
		}
		gpus = append(gpus, g)
	}
	return gpus
}

// parseSizeText reads "8 GB" / "1536 MB".
func parseSizeText(s string) uint64 {
	f := strings.Fields(s)
	if len(f) != 2 {
		return 0
	}
	n, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(f[1]) {
	case "GB":
		return uint64(n * (1 << 30))
	case "MB":
		return uint64(n * (1 << 20))
	}
	return 0
}

// pnpMatches reports whether a driver's MatchingDeviceId
// ("pci\ven_1002&dev_73df&rev_c5") fits a PnP device ID
// ("PCI\VEN_1002&DEV_73DF&SUBSYS_2310148C&REV_C5\6&…"): every part of
// the match must appear in the device's hardware ID, in any order.
func pnpMatches(pnp, match string) bool {
	pnp, match = strings.ToLower(pnp), strings.ToLower(match)
	pBus, pRest, ok1 := strings.Cut(pnp, `\`)
	mBus, mRest, ok2 := strings.Cut(match, `\`)
	if !ok1 || !ok2 || pBus != mBus {
		return false
	}
	hwid, _, _ := strings.Cut(pRest, `\`)
	have := map[string]bool{}
	for _, t := range strings.Split(hwid, "&") {
		have[t] = true
	}
	for _, t := range strings.Split(mRest, "&") {
		if !have[t] {
			return false
		}
	}
	return mRest != ""
}

// parseSPDisplayMonitors reads the displays ("spdisplays_ndrvs") of the
// graphics adapters in "system_profiler SPDisplaysDataType -json" (macOS).
func parseSPDisplayMonitors(out string) []protocol.Display {
	var r struct {
		Items []struct {
			Displays []map[string]any `json:"spdisplays_ndrvs"`
		} `json:"SPDisplaysDataType"`
	}
	if json.Unmarshal([]byte(out), &r) != nil {
		return nil
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
	var ds []protocol.Display
	for _, it := range r.Items {
		for _, m := range it.Displays {
			d := protocol.Display{Name: str(m, "_name")}
			if v, err := strconv.ParseUint(str(m, "_spdisplays_display-vendor-id"), 16, 16); err == nil {
				d.Manufacturer = pnpVendor(uint16(v))
			}
			if y, _ := strconv.Atoi(str(m, "_spdisplays_display-year")); y > 1990 {
				d.Year = y
				d.Week, _ = strconv.Atoi(str(m, "_spdisplays_display-week"))
			}
			if s := str(m, "_spdisplays_display-serial-number"); s != "" && s != "0" {
				d.Serial = s
			}
			fmt.Sscanf(str(m, "_spdisplays_pixels"), "%d x %d", &d.Width, &d.Height)
			if str(m, "spdisplays_connection_type") == "spdisplays_internal" {
				d.Connection, d.BuiltIn = "internal", true
			}
			ds = append(ds, d)
		}
	}
	return ds
}
