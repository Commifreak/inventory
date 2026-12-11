package agent

import (
	"encoding/binary"
	"strings"
	"time"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows/registry"

	"github.com/commifreak/inventory/internal/protocol"
)

type win32VideoController struct {
	Name          string
	PNPDeviceID   string
	DriverVersion string
	DriverDate    time.Time
	AdapterRAM    uint32
}

// displayClass is the registry class key of display adapters.
const displayClass = `SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}`

// displayDriverKey is what the driver's class key adds: the real memory
// size (AdapterRAM stops at 4 GiB) and AMD's Adrenalin version.
type displayDriverKey struct {
	match, desc, radeon string
	vram                uint64
}

func displayDriverKeys() []displayDriverKey {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, displayClass, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	subs, _ := k.ReadSubKeyNames(-1)
	var out []displayDriverKey
	for _, sub := range subs {
		sk, err := registry.OpenKey(k, sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		d := displayDriverKey{}
		d.match, _, _ = sk.GetStringValue("MatchingDeviceId")
		d.desc, _, _ = sk.GetStringValue("DriverDesc")
		d.radeon, _, _ = sk.GetStringValue("RadeonSoftwareVersion")
		if v, _, err := sk.GetIntegerValue("HardwareInformation.qwMemorySize"); err == nil {
			d.vram = v
		} else if b, _, err := sk.GetBinaryValue("HardwareInformation.MemorySize"); err == nil && len(b) >= 4 {
			d.vram = uint64(binary.LittleEndian.Uint32(b))
		} else if v, _, err := sk.GetIntegerValue("HardwareInformation.MemorySize"); err == nil {
			d.vram = v
		}
		sk.Close()
		if d.match != "" {
			out = append(out, d)
		}
	}
	return out
}

// windowsGPUs lists the PCI graphics adapters (virtual and remote display
// adapters are left out).
func windowsGPUs() ([]protocol.GPU, error) {
	var vcs []win32VideoController
	if err := wmi.Query("SELECT Name, PNPDeviceID, DriverVersion, DriverDate, AdapterRAM FROM Win32_VideoController", &vcs); err != nil {
		return nil, err
	}
	keys := displayDriverKeys()
	var gpus []protocol.GPU
	for _, vc := range vcs {
		if !strings.HasPrefix(strings.ToUpper(vc.PNPDeviceID), `PCI\`) {
			continue
		}
		g := protocol.GPU{Name: strings.TrimSpace(vc.Name), DriverVersion: vc.DriverVersion, DriverDate: vc.DriverDate,
			VRAMBytes: uint64(vc.AdapterRAM), Location: vc.PNPDeviceID}
		vendor := ""
		if m := pciVenRe.FindStringSubmatch(strings.ToUpper(vc.PNPDeviceID)); m != nil {
			vendor = strings.ToLower(m[1])
			g.Vendor = pciVendorFallback[vendor]
		}
		for _, k := range keys {
			if strings.HasPrefix(strings.ToLower(vc.PNPDeviceID), strings.ToLower(k.match)) && (k.desc == "" || strings.EqualFold(k.desc, vc.Name)) {
				if k.vram > g.VRAMBytes {
					g.VRAMBytes = k.vram
				}
				if k.radeon != "" {
					g.DriverPackage = "Adrenalin " + k.radeon
				}
				break
			}
		}
		if vendor == "10de" {
			if v := nvidiaPackageVersion(vc.DriverVersion); v != "" {
				g.DriverPackage = "NVIDIA " + v
			}
		}
		gpus = append(gpus, g)
	}
	return gpus, nil
}
