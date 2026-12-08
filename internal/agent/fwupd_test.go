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
		{"Id":"lvfs-testing","Kind":"download","Enabled":false,"ModificationTime":1764999999},{"Id":"vendor","Kind":"local","Enabled":true}]}`, nil)
	if !enabled || !ts.Equal(time.Unix(1764633600, 0)) {
		t.Errorf("remotes: %v %v", ts, enabled)
	}
	// fwupd 2.x: "Mtime"; -1 = never refreshed, then the cache file's time.
	cache := func(string) time.Time { return time.Unix(1700000000, 0) }
	if ts, _ := fwupdRemotes(`{"Remotes":[{"Id":"lvfs","Kind":"download","Enabled":true,"Mtime":1796725553}]}`, cache); !ts.Equal(time.Unix(1796725553, 0)) {
		t.Errorf("Mtime: %v", ts)
	}
	if ts, _ := fwupdRemotes(`{"Remotes":[{"Id":"lvfs","Kind":"download","Enabled":true,"Mtime":-1,"FilenameCache":"/var/lib/fwupd/metadata/lvfs/firmware.xml.zst"}]}`, cache); !ts.Equal(time.Unix(1700000000, 0)) {
		t.Errorf("cache file time: %v", ts)
	}
	if _, enabled := fwupdRemotes(`{"Remotes":[{"Id":"lvfs","Kind":"download","Enabled":false}]}`, nil); enabled {
		t.Error("disabled LVFS counted")
	}
	h := fwupdHistory(`{"Devices":[
		{"Name":"System Firmware","Version":"0.1.47","UpdateState":"success","Modified":1760000000,"Releases":[{"Version":"0.1.47"}]},
		{"Name":"WD Blue SN570 1TB","Version":"234100WD","UpdateState":"failed","UpdateError":"device did not come back","Modified":1764700000,"Releases":[{"Version":"234110WD"}]}]}`)
	if len(h) != 2 || h[0].Name != "WD Blue SN570 1TB" || h[0].State != "failed" || h[0].Version != "234110WD" || h[0].Error == "" {
		t.Errorf("history: %+v", h)
	}
	// fwupd 2.x writes UpdateState as a number.
	h = fwupdHistory(`{"Devices":[{"Name":"UEFI dbx","Version":"20230501","UpdateState":3,"UpdateError":"failed to run update on reboot: expected 20260707 and got (null)","Created":1796720000,"Releases":[{"Version":"20260707"}]},
		{"Name":"TPM","UpdateState":4,"Created":1796700000},{"Name":"SSD","UpdateState":"2","Created":1796600000}]}`)
	if len(h) != 3 || h[0].State != "failed" || h[0].Version != "20260707" || h[1].State != "needs-reboot" || h[2].State != "success" {
		t.Errorf("numeric states: %+v", h)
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
	// fwupd 2.x: no HostSecurityId; levels without HsiLevel are runtime checks.
	hsi = fwupdSecurity("Idle…\n" + `{"SecurityAttributes":[
		{"AppstreamId":"org.fwupd.hsi.Kernel.Tainted","HsiResult":"not-tainted","Name":"Linux kernel","Flags":["success","runtime-issue"]},
		{"AppstreamId":"org.fwupd.hsi.Uefi.SecureBoot","HsiLevel":1,"HsiResult":"not-enabled","Name":"UEFI secure boot","Flags":["action-config-fw"]},
		{"AppstreamId":"org.fwupd.hsi.Tpm.Version20","HsiLevel":1,"HsiResult":"found","Name":"TPM v2.0","Flags":["success"]},
		{"AppstreamId":"org.fwupd.hsi.Iommu","HsiLevel":2,"HsiResult":"enabled","Name":"IOMMU","Flags":["success"]}]}`)
	if hsi == nil || hsi.Level != "HSI:0" || hsi.RuntimeIssue || len(hsi.Attributes) != 4 {
		t.Errorf("fwupd 2.x: %+v", hsi)
	}
	hsi = fwupdSecurity(`{"SecurityAttributes":[
		{"AppstreamId":"org.fwupd.hsi.Kernel.Lockdown","HsiResult":"not-enabled","Name":"Linux kernel lockdown","Flags":["runtime-issue"]},
		{"AppstreamId":"org.fwupd.hsi.Uefi.SecureBoot","HsiLevel":1,"HsiResult":"enabled","Flags":["success"]},
		{"AppstreamId":"org.fwupd.hsi.Iommu","HsiLevel":2,"HsiResult":"not-found","Flags":[]},
		{"AppstreamId":"org.fwupd.hsi.Cet","HsiLevel":3,"HsiResult":"enabled","Flags":["success"]}]}`)
	if hsi == nil || hsi.Level != "HSI:1" || !hsi.RuntimeIssue {
		t.Errorf("computed level: %+v", hsi)
	}
	if fwupdSecurity("Not supported as running in virtual machine") != nil {
		t.Error("error text parsed")
	}
}
