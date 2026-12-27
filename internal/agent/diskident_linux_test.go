package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestLinuxEventDisks(t *testing.T) {
	const unsure = " (cannot be identified for certain)"
	start := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	min := time.Minute
	reading := func(mono time.Duration) diskReading {
		return diskReading{At: start.Add(mono), From: mono, To: mono + time.Second}
	}
	line := func(boot string, mono time.Duration, msg string) kmsg {
		return kmsg{t: start.Add(mono), msg: msg, src: "journal", boot: boot, mono: mono}
	}
	a := KnownDisk{Name: "Example HDD (SATA, serial A)", Host: "1"}
	b := KnownDisk{Name: "Example HDD (SATA, serial B)", Host: "1"}
	usb := KnownDisk{Name: "Backup (USB, serial U)", External: true, Host: "6"}
	sight := func(boot string, first, last time.Duration, sdb KnownDisk) DiskSighting {
		return DiskSighting{Boot: boot, First: reading(first), Last: reading(last), Disks: map[string]KnownDisk{"sdb": sdb, "sdc": usb, "nvme0": {Name: "NVMe"}},
			Ports: map[string]string{"ata2": "sdb"}, Layers: map[string]string{"dm-0": "sdc"}}
	}
	const ioErr = "I/O error, dev sdb, sector 5"
	for _, c := range []struct {
		name      string
		sightings []DiskSighting
		attached  []kmsg
		event     kmsg
		oldest    kmsg
		since     time.Duration
		want      string
		external  bool
	}{
		{name: "same boot", sightings: []DiskSighting{sight("x", 60*min, 60*min, a)}, event: line("x", 10*min, ioErr), want: "sdb – " + a.Name},
		{name: "disk gone at the current reading", sightings: []DiskSighting{sight("x", 5*min, 15*min, a), {Boot: "x", First: reading(60 * min), Last: reading(60 * min)}},
			event: line("x", 20*min, ioErr), want: "sdb – " + a.Name},
		{name: "restart since then", sightings: []DiskSighting{sight("y", 5*min, 5*min, a)}, event: line("x", 60*min, ioErr), want: "sdb" + unsure},
		{name: "before the restart, read then", sightings: []DiskSighting{sight("x", 5*min, 5*min, a), sight("y", 5*min, 5*min, b)}, event: line("x", 60*min, ioErr), want: "sdb – " + a.Name},
		{name: "hot swap: event before", sightings: []DiskSighting{sight("x", 5*min, 5*min, a), sight("x", 60*min, 60*min, b)},
			attached: []kmsg{line("x", 30*min, "sd 1:0:0:0: [sdb] Attached SCSI disk")}, event: line("x", 20*min, ioErr), want: "sdb – " + a.Name},
		{name: "hot swap: event after", sightings: []DiskSighting{sight("x", 5*min, 5*min, a), sight("x", 60*min, 60*min, b)},
			attached: []kmsg{line("x", 30*min, "sd 1:0:0:0: [sdb] Attached SCSI disk")}, event: line("x", 40*min, ioErr), want: "sdb – " + b.Name},
		{name: "swapped twice between the readings", sightings: []DiskSighting{sight("x", 5*min, 60*min, a)},
			attached: []kmsg{line("x", 30*min, "sd 1:0:0:0: [sdb] Attached SCSI disk"), line("x", 50*min, "sd 1:0:0:0: [sdb] Attached SCSI disk")}, event: line("x", 40*min, ioErr), want: "sdb" + unsure},
		{name: "error of a new disk before it has its name", sightings: []DiskSighting{sight("x", 5*min, 5*min, a)},
			attached: []kmsg{line("x", 30*min, "scsi 1:0:0:0: Direct-Access     ATA      Example 0001 PQ: 0 ANSI: 5")}, event: line("x", 30*min+1, ioErr), want: "sdb" + unsure},
		{name: "other disk attached", sightings: []DiskSighting{sight("x", 5*min, 5*min, a)},
			attached: []kmsg{line("x", 30*min, "sd 6:0:0:0: [sdc] Attached SCSI disk")}, event: line("x", 40*min, ioErr), want: "sdb – " + a.Name},
		{name: "log does not reach back to the reading", sightings: []DiskSighting{sight("x", 5*min, 5*min, a)}, oldest: line("x", 10*min, ""), event: line("x", 40*min, ioErr), want: "sdb" + unsure},
		{name: "lines since the reading not read", sightings: []DiskSighting{sight("x", 5*min, 5*min, a)}, since: 10 * min, event: line("x", 40*min, ioErr), want: "sdb" + unsure},
		{name: "boot unknown", sightings: []DiskSighting{sight("", 60*min, 60*min, a)}, event: line("", 10*min, ioErr), want: "sdb" + unsure},
		{name: "partition on USB", sightings: []DiskSighting{sight("x", 60*min, 60*min, a)}, event: line("x", 10*min, "EXT4-fs error (device sdc1): bad"), want: "sdc1 – " + usb.Name, external: true},
		{name: "port", sightings: []DiskSighting{sight("x", 60*min, 60*min, a)}, event: line("x", 10*min, "ata2.00: failed command: READ"), want: "sdb – " + a.Name},
		{name: "port with another disk since", sightings: []DiskSighting{sight("x", 5*min, 5*min, a)},
			attached: []kmsg{line("x", 30*min, "sd 1:0:0:0: [sdd] Attached SCSI disk")}, event: line("x", 40*min, "ata2.00: failed command: READ"), want: "ata2" + unsure},
		{name: "namespace", sightings: []DiskSighting{sight("x", 60*min, 60*min, a)}, event: line("x", 10*min, "I/O error, dev nvme0n1, sector 5"), want: "nvme0n1 – NVMe"},
		{name: "encrypted USB disk", sightings: []DiskSighting{sight("x", 5*min, 15*min, a)}, event: line("x", 10*min, "EXT4-fs error (device dm-0): bad"), want: "dm-0 on sdc – " + usb.Name, external: true},
		{name: "device mapper without a later reading", sightings: []DiskSighting{sight("x", 5*min, 5*min, a)}, event: line("x", 10*min, "EXT4-fs error (device dm-0): bad"), want: "dm-0"},
	} {
		id := newDiskIdent(&State{Disks: c.sightings}, append(c.attached, c.event), nil, start.Add(c.since), c.oldest)
		evs := parseKernelRecords([]kmsg{c.event}, id)
		if len(evs) != 1 || evs[0].Device != c.want || evs[0].External != c.external {
			t.Errorf("%s: %+v, want %q", c.name, evs, c.want)
		}
	}
}

// Without a journal the ring buffer's clock is only roughly the same.
func TestDmesgEventDisks(t *testing.T) {
	boot := bootID()
	if boot == "" {
		t.Skip("no boot ID")
	}
	s := DiskSighting{Boot: boot, First: diskReading{From: 100 * time.Hour, To: 100 * time.Hour}, Disks: map[string]KnownDisk{"sdb": {Name: "HDD"}}}
	s.Last = s.First
	for _, c := range []struct {
		attached time.Duration
		known    bool
	}{{time.Second, true}, {50*time.Hour - 5*time.Second, false}, {51 * time.Hour, false}} {
		recs := []kmsg{{msg: "Linux version", src: "dmesg", boot: boot}, {msg: "sd 1:0:0:0: [sdb] Attached SCSI disk", src: "dmesg", boot: boot, mono: c.attached},
			{msg: "I/O error, dev sdb, sector 5", src: "dmesg", boot: boot, mono: 50 * time.Hour}}
		evs := parseKernelRecords(recs, newDiskIdent(&State{Disks: []DiskSighting{s}}, nil, recs, time.Now(), kmsg{}))
		if len(evs) != 1 || (evs[0].Device == "sdb – HDD") != c.known {
			t.Errorf("attached at %v: %+v", c.attached, evs)
		}
	}
}

func TestLinuxSighting(t *testing.T) {
	sys := t.TempDir()
	link := func(name, dev string) {
		if err := os.MkdirAll(filepath.Join(sys, dev), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.MkdirAll(filepath.Join(sys, "block", name), 0o755)
		if err := os.Symlink(filepath.Join(sys, dev), filepath.Join(sys, "block", name, "device")); err != nil {
			t.Fatal(err)
		}
	}
	link("sda", "devices/pci0/ata1/host0/target0:0:0/0:0:0:0")
	link("sdb", "devices/pci0/ata2/host1/target1:0:0/1:0:0:0")
	link("sdc", "devices/pci0/ata2/host1/target1:1:0/1:1:0:0") // port multiplier
	link("sdd", "devices/pci0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0")
	link("nvme0n1", "devices/pci0/nvme/nvme0")
	link("nvme1n1", "devices/virtual/nvme-subsystem/nvme-subsys1")
	_ = os.MkdirAll(filepath.Join(sys, "devices/virtual/nvme-subsystem/nvme-subsys1/nvme2"), 0o755)
	raid := lsblkDev{Name: "md0", Type: "raid1", Mountpoint: "/"}
	blk := []lsblkDev{
		{Name: "sda", Tran: "sata", Model: "Example HDD", Serial: "A", Children: []lsblkDev{{Name: "sda1", Children: []lsblkDev{raid}}}},
		{Name: "sdb", Tran: "sata", Model: "Example HDD", Serial: "B", Children: []lsblkDev{{Name: "sdb1", Children: []lsblkDev{raid}}}},
		{Name: "sdc", Tran: "sata"},
		{Name: "sdd", Tran: "usb", Model: "Stick", Children: []lsblkDev{{Name: "sdd1", Children: []lsblkDev{{Name: "dm-0", Type: "crypt"}}}}},
		{Name: "nvme0n1", Tran: "nvme", Model: "Example NVMe"}, {Name: "nvme1n1", Tran: "nvme", Model: "Other"},
		{Name: "loop0"},
	}
	s := linuxSighting(blk, diskPorts(sys), "")
	want := map[string]KnownDisk{
		"sda": {Name: "Example HDD (system disk, SATA, serial A)", Host: "0", ID: "A"}, "sdb": {Name: "Example HDD (system disk, SATA, serial B)", Host: "1", ID: "B"},
		"sdc": {Name: "unknown model (SATA)", Host: "1"}, "sdd": {Name: "Stick (USB)", External: true, Host: "6"}, "nvme0": {Name: "Example NVMe (NVMe)"},
	}
	for name, k := range want {
		if s.Disks[name] != k {
			t.Errorf("%s: %+v, want %+v", name, s.Disks[name], k)
		}
	}
	if len(s.Disks) != len(want) { // nvme1n1 belongs to controller nvme2
		t.Errorf("disks: %+v", s.Disks)
	}
	if len(s.Ports) != 1 || s.Ports["ata1"] != "sda" || len(s.Layers) != 1 || s.Layers["dm-0"] != "sdd" {
		t.Errorf("ports %v, layers %v", s.Ports, s.Layers)
	}
	arrays := []protocol.RAIDArray{{Name: "md0", Members: []protocol.RAIDMember{{Device: "sdb1"}, {Device: "sdz1"}}}}
	nameRAIDMembers(arrays, s)
	if m := arrays[0].Members; m[0].Serial != "B" || m[0].Disk != want["sdb"].Name || m[1].Disk != "" || m[1].Serial != "" {
		t.Errorf("RAID members: %+v", m)
	}
	// Home Assistant OS on a USB disk: the add-on does not see its mounts.
	if s := linuxSighting(blk[3:4], nil, "sdd"); s.Disks["sdd"].External {
		t.Errorf("system disk on USB: %+v", s.Disks["sdd"])
	}
}

func TestAddSighting(t *testing.T) {
	now := time.Now()
	at := func(ago time.Duration) diskReading { return diskReading{At: now.Add(-ago), From: 1000*time.Hour - ago} }
	sight := func(name string, ago time.Duration) DiskSighting {
		return DiskSighting{Boot: "x", First: at(ago), Last: at(ago), Disks: map[string]KnownDisk{"sda": {Name: name}}}
	}
	var list []DiskSighting
	for _, s := range []DiskSighting{sight("old", 40*24*time.Hour), sight("a", 3*time.Hour), sight("a", 2*time.Hour), sight("b", time.Hour), sight("a", 0)} {
		list = addSighting(list, s, now)
	}
	if len(list) != 3 || list[0].First != at(3*time.Hour) || list[0].Last != at(2*time.Hour) || list[1].Disks["sda"].Name != "b" {
		t.Errorf("list: %+v", list)
	}
	for i := range 100 {
		list = addSighting(list, sight(string(rune('0'+i)), 0), now)
	}
	if len(list) != maxDiskSightings {
		t.Errorf("%d sightings kept", len(list))
	}
}

func TestReadDisksHere(t *testing.T) {
	st := &State{}
	st.recordDisks(context.Background()) // must not fail or hang on any system
	for _, s := range st.Disks {
		t.Logf("%+v", s)
	}
}
