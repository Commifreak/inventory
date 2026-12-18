package agent

import "testing"

func TestNvidiaPackageVersion(t *testing.T) {
	for in, want := range map[string]string{"32.0.15.6094": "560.94", "31.0.15.3623": "536.23", "32.0.15.7270": "572.70", "27.21.14.5671": "456.71", "1.2.3": ""} {
		if got := nvidiaPackageVersion(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestParseNvidiaSMI(t *testing.T) {
	m := parseNvidiaSMI("00000000:01:00.0, 8188, 560.35.03\n00000000:2B:00.0, 24576, 560.35.03\n")
	if g := m["0000:01:00.0"]; g.VRAM != 8188<<20 || g.Version != "560.35.03" {
		t.Errorf("first: %+v", g)
	}
	if _, ok := m["0000:2b:00.0"]; !ok {
		t.Errorf("second not found: %v", m)
	}
}

func TestParseSPDisplays(t *testing.T) {
	gpus := parseSPDisplays(`{"SPDisplaysDataType":[{"sppci_model":"Apple M2","spdisplays_vendor":"sppci_vendor_Apple","sppci_cores":"10","sppci_bus":"spdisplays_builtin"},
		{"sppci_model":"AMD Radeon Pro 5500M","spdisplays_vendor":"sppci_vendor_amd","spdisplays_vram":"8 GB","sppci_bus":"spdisplays_pcie_device"},
		{"sppci_model":"Intel UHD Graphics 630","spdisplays_vram_shared":"1536 MB"}]}`)
	if len(gpus) != 3 || gpus[0].Vendor != "Apple" || gpus[1].VRAMBytes != 8<<30 || gpus[2].VRAMBytes != 1536<<20 {
		t.Errorf("gpus: %+v", gpus)
	}
}

func TestPnpMatches(t *testing.T) {
	pnp := `PCI\VEN_1002&DEV_73DF&SUBSYS_2310148C&REV_C5\6&391DA5B4&0&00000009`
	for match, want := range map[string]bool{
		`pci\ven_1002&dev_73df&rev_c5`:          true, // AMD writes the revision, the device ID has SUBSYS in between
		`PCI\VEN_1002&DEV_73DF`:                 true,
		`pci\ven_1002&dev_73df&subsys_2310148c`: true,
		`pci\ven_1002&dev_73bf&rev_c5`:          false,
		`pci\ven_1002&dev_73df&rev_c1`:          false,
		`usb\ven_1002&dev_73df`:                 false,
		`pci\`:                                  false,
	} {
		if got := pnpMatches(pnp, match); got != want {
			t.Errorf("%s: %v, want %v", match, got, want)
		}
	}
}

func TestParseSPDisplayMonitors(t *testing.T) {
	ds := parseSPDisplayMonitors(`{"SPDisplaysDataType":[{"sppci_model":"Apple M2","spdisplays_ndrvs":[
		{"_name":"Color LCD","_spdisplays_display-vendor-id":"610","_spdisplays_display-year":"0","_spdisplays_pixels":"2560 x 1664","spdisplays_connection_type":"spdisplays_internal"},
		{"_name":"DELL U2723QE","_spdisplays_display-vendor-id":"10ac","_spdisplays_display-year":"2024","_spdisplays_display-week":"18","_spdisplays_display-serial-number":"4c4d3837","_spdisplays_pixels":"3840 x 2160"}]}]}`)
	if len(ds) != 2 || !ds[0].BuiltIn || ds[0].Manufacturer != "Apple" || ds[0].Width != 2560 || ds[0].Year != 0 ||
		ds[1].Manufacturer != "Dell" || ds[1].Year != 2024 || ds[1].Week != 18 || ds[1].Height != 2160 || ds[1].BuiltIn {
		t.Errorf("displays: %+v", ds)
	}
}
