package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// linuxGPUs lists the PCI display controllers (class 0x03) with their
// kernel driver. VRAM comes from amdgpu's sysfs or nvidia-smi; the NVIDIA
// driver version from its kernel module. sys relocates /sys for tests.
func linuxGPUs(ctx context.Context, sys string) []protocol.GPU {
	devs, _ := filepath.Glob(filepath.Join(sys, "bus/pci/devices/*"))
	type pciDev struct{ path, vendor, device string }
	var found []pciDev
	wanted := map[string]bool{}
	for _, d := range devs {
		class, err := strconv.ParseUint(strings.TrimPrefix(readTrim(filepath.Join(d, "class")), "0x"), 16, 32)
		if err != nil || class>>16 != 0x03 {
			continue
		}
		v := strings.TrimPrefix(readTrim(filepath.Join(d, "vendor")), "0x")
		dev := strings.TrimPrefix(readTrim(filepath.Join(d, "device")), "0x")
		found = append(found, pciDev{d, v, dev})
		wanted[v], wanted[v+":"+dev] = true, true
	}
	if len(found) == 0 {
		return nil
	}
	names := pciIDNames(wanted)
	var smi map[string]struct {
		VRAM    uint64
		Version string
	}
	var gpus []protocol.GPU
	for _, p := range found {
		g := protocol.GPU{Location: filepath.Base(p.path), Vendor: names[p.vendor]}
		if g.Vendor == "" {
			g.Vendor = pciVendorFallback[p.vendor]
		}
		g.Name = names[p.vendor+":"+p.device]
		if g.Name == "" {
			g.Name = strings.TrimSpace(g.Vendor+" graphics") + " [" + p.vendor + ":" + p.device + "]"
		}
		if drv, err := os.Readlink(filepath.Join(p.path, "driver")); err == nil {
			g.Driver = filepath.Base(drv)
		}
		if n, err := strconv.ParseUint(readTrim(filepath.Join(p.path, "mem_info_vram_total")), 10, 64); err == nil {
			g.VRAMBytes = n // amdgpu
		}
		if g.Driver == "nvidia" {
			g.DriverVersion = readTrim(filepath.Join(sys, "module/nvidia/version"))
			if smi == nil && hasCmd("nvidia-smi") {
				out, _ := runCmd(ctx, "nvidia-smi", "--query-gpu=pci.bus_id,memory.total,driver_version", "--format=csv,noheader,nounits")
				smi = parseNvidiaSMI(out)
			}
			if s, ok := smi[strings.ToLower(g.Location)]; ok {
				g.VRAMBytes = s.VRAM
				if g.DriverVersion == "" {
					g.DriverVersion = s.Version
				}
			}
		}
		gpus = append(gpus, g)
	}
	return gpus
}
