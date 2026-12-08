package agent

import (
	"testing"
	"time"
)

const fwDevices = `WARNING: some warning
{
  "Devices" : [
    {
      "Name" : "System Firmware",
      "DeviceId" : "aaa",
      "Vendor" : "LENOVO",
      "Version" : "0.1.47",
      "Flags" : [ "internal", "updatable", "require-ac", "supported", "registered", "needs-reboot" ]
    },
    {
      "Name" : "WD Blue SN570 1TB",
      "DeviceId" : "bbb",
      "Vendor" : "Western Digital",
      "Version" : "234110WD",
      "Flags" : [ "internal", "updatable", "registered" ]
    },
    {
      "Name" : "Core™ i5-8250U",
      "DeviceId" : "ccc",
      "Flags" : [ "internal", "registered" ]
    },
    {
      "Name" : "TPM",
      "DeviceId" : "ddd",
      "Version" : "7.2.3.1",
      "Flags" : [ "internal", "registered" ]
    }
  ]
}`

const fwUpdates = `{
  "Devices" : [
    {
      "Name" : "System Firmware",
      "DeviceId" : "aaa",
      "Releases" : [
        { "Version" : "0.1.45", "Flags" : [ "is-downgrade" ] },
        { "Version" : "0.1.52", "Summary" : "Lenovo ThinkPad T480 System Firmware", "Urgency" : "high", "Created" : 1764547200,
          "Issues" : [ "CVE-2025-1234" ], "Flags" : [ "trusted-payload", "is-upgrade" ] }
      ]
    }
  ]
}`

func TestFwupdDevices(t *testing.T) {
	devs, err := fwupdDevices(fwDevices, fwUpdates)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 3 { // the CPU has no version
		t.Fatalf("devices: %+v", devs)
	}
	sys := devs[0]
	if sys.Name != "System Firmware" || !sys.Updatable || sys.Update == nil || sys.Update.Version != "0.1.52" || sys.Update.Urgency != "high" ||
		len(sys.Update.Issues) != 1 || !sys.Update.Released.Equal(time.Unix(1764547200, 0)) {
		t.Errorf("system firmware: %+v %+v", sys, sys.Update)
	}
	if devs[1].Update != nil || devs[2].Updatable {
		t.Errorf("others: %+v", devs[1:])
	}
	// get-updates without updates (exit code 2, no JSON).
	if devs, err := fwupdDevices(fwDevices, "No updates available"); err != nil || devs[0].Update != nil {
		t.Errorf("no updates: %v %+v", err, devs)
	}
}

func TestFwupdRemotesHistory(t *testing.T) {
	ts, enabled := fwupdRemotes(`{"Remotes":[{"Id":"lvfs","Kind":"download","Enabled":"true","ModificationTime":1764633600},
		{"Id":"lvfs-testing","Kind":"download","Enabled":false,"ModificationTime":1764999999},{"Id":"vendor","Kind":"local","Enabled":true}]}`)
	if !enabled || !ts.Equal(time.Unix(1764633600, 0)) {
		t.Errorf("remotes: %v %v", ts, enabled)
	}
	if _, enabled := fwupdRemotes(`{"Remotes":[{"Id":"lvfs","Kind":"download","Enabled":false}]}`); enabled {
		t.Error("disabled LVFS counted")
	}
	h := fwupdHistory(`{"Devices":[
		{"Name":"System Firmware","Version":"0.1.47","UpdateState":"success","Modified":1760000000,"Releases":[{"Version":"0.1.47"}]},
		{"Name":"WD Blue SN570 1TB","Version":"234100WD","UpdateState":"failed","UpdateError":"device did not come back","Modified":1764700000,"Releases":[{"Version":"234110WD"}]}]}`)
	if len(h) != 2 || h[0].Name != "WD Blue SN570 1TB" || h[0].State != "failed" || h[0].Version != "234110WD" || h[0].Error == "" {
		t.Errorf("history: %+v", h)
	}
}

func TestFwupdSecurity(t *testing.T) {
	hsi := fwupdSecurity(`{"HostSecurityId":"HSI:1! (v2.0.7)","SecurityAttributes":[
		{"AppstreamId":"org.fwupd.hsi.Uefi.SecureBoot","HsiLevel":1,"HsiResult":"enabled","Name":"UEFI secure boot","Flags":["success"]},
		{"AppstreamId":"org.fwupd.hsi.Iommu","HsiLevel":2,"HsiResult":"not-found","Flags":["action-config-fw"]},
		{"AppstreamId":"org.fwupd.hsi.Kernel.Tainted","HsiLevel":0,"HsiResult":"tainted","Name":"Linux kernel","Flags":["runtime-issue"]},
		{"AppstreamId":"org.fwupd.hsi.Old","HsiLevel":3,"Flags":["obsoleted"]}]}`)
	if hsi == nil || hsi.Level != "HSI:1" || !hsi.RuntimeIssue || hsi.Version != "2.0.7" || len(hsi.Attributes) != 3 {
		t.Fatalf("hsi: %+v", hsi)
	}
	if a := hsi.Attributes[1]; a.Name != "Iommu" || a.Success || a.Level != 2 || a.Result != "not-found" {
		t.Errorf("iommu: %+v", a)
	}
	if hsi := fwupdSecurity(`{"HostSecurityId":"HSI:3 (v1.8.12)"}`); hsi == nil || hsi.RuntimeIssue || hsi.Version != "1.8.12" {
		t.Errorf("old format: %+v", hsi)
	}
	if fwupdSecurity("Not supported as running in virtual machine") != nil {
		t.Error("error text parsed")
	}
}
