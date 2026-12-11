package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxGPUs(t *testing.T) {
	oldIDs := pciIDsFiles
	pciIDsFiles = nil // independent of the host's pci.ids
	defer func() { pciIDsFiles = oldIDs }()
	sys := t.TempDir()
	dev := func(addr, class, vendor, device, driver string, files map[string]string) {
		d := filepath.Join(sys, "bus/pci/devices", addr)
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "class"), []byte(class+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "vendor"), []byte(vendor+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "device"), []byte(device+"\n"), 0o644)
		if driver != "" {
			_ = os.Symlink("../../../bus/pci/drivers/"+driver, filepath.Join(d, "driver"))
		}
		for k, v := range files {
			_ = os.WriteFile(filepath.Join(d, k), []byte(v), 0o644)
		}
	}
	dev("0000:03:00.0", "0x030000", "0x1002", "0x7550", "amdgpu", map[string]string{"mem_info_vram_total": "17163091968\n"})
	dev("0000:00:02.0", "0x030000", "0x8086", "0x46a6", "i915", nil)
	dev("0000:01:00.0", "0x010802", "0x144d", "0xa80a", "nvme", nil) // not a GPU
	gpus := linuxGPUs(context.Background(), sys)
	if len(gpus) != 2 {
		t.Fatalf("gpus: %+v", gpus)
	}
	byLoc := map[string]int{}
	for i, g := range gpus {
		byLoc[g.Location] = i
	}
	amd := gpus[byLoc["0000:03:00.0"]]
	if amd.Vendor != "AMD" || amd.Driver != "amdgpu" || amd.VRAMBytes != 17163091968 || amd.Name != "AMD graphics [1002:7550]" {
		t.Errorf("amd: %+v", amd)
	}
	if intel := gpus[byLoc["0000:00:02.0"]]; intel.Driver != "i915" || intel.VRAMBytes != 0 {
		t.Errorf("intel: %+v", intel)
	}
}
