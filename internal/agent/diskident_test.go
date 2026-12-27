package agent

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestWindowsEventDisks(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 12, 27, 12, m, 0, 0, time.UTC) }
	mark := func(rec, m int) string {
		return fmt.Sprintf(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-General'/><EventID>12</EventID><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID></System></Event>`, at(m).Format(time.RFC3339Nano), rec)
	}
	marks, err := parseBootMarks(mark(200, 30) + mark(100, 0)) // newest first
	if err != nil || len(marks) != 2 || marks[0].rec != 100 {
		t.Fatalf("marks: %+v %v", marks, err)
	}
	ssd := KnownDisk{Name: "Example SSD (system disk, SATA, C:, serial S1)", ID: "ssd"}
	hdd := KnownDisk{Name: "Example HDD (SATA, D:, serial S2)", ID: "hdd"}
	stick := KnownDisk{Name: "Example Stick (USB)", ID: "stick", External: true}
	sightings := []DiskSighting{
		{Boot: marks[0].id(), Last: diskReading{At: at(10)}, Disks: map[string]KnownDisk{"0/0": ssd, "1/1": hdd, "2/2": {ID: "x", Ambiguous: true}}},
		{Boot: marks[1].id(), Last: diskReading{At: at(40)}, Disks: map[string]KnownDisk{"0/0": ssd, "1/1": stick, "2/2": hdd}},
	}
	const unsure = " (cannot be identified for certain)"
	for _, c := range []struct {
		name, device string
		rec, min     int
		want         string
		external     bool
	}{
		{"before the restart", `\Device\Harddisk1\DR1`, 150, 20, "Disk 1 – Example HDD (SATA, D:, serial S2)", false},
		{"same name after the restart", `\Device\Harddisk1\DR1`, 250, 35, "Disk 1 – Example Stick (USB)", true},
		{"other device object", `\Device\Harddisk1\DR7`, 250, 35, "Disk 1" + unsure, false}, // gone: no reason to call it external
		{"two disks with this name", `\Device\Harddisk2\DR2`, 150, 20, "Disk 2" + unsure, false},
		{"older than the log", `\Device\Harddisk1\DR1`, 50, 1, "Disk 1" + unsure, false},
		{"logged before the mark of its start", `\Device\Harddisk1\DR1`, 199, 30, "Disk 1" + unsure, false},
		{"clock set back", `\Device\Harddisk1\DR1`, 250, 20, "Disk 1" + unsure, false},
		{"no device object", `\Device\Harddisk1\Partition1`, 250, 35, "Disk 1" + unsure, false},
		{"controller", `\Device\RaidPort0`, 250, 35, `\Device\RaidPort0`, false},
	} {
		evs := []protocol.CriticalEvent{{Kind: protocol.EventDiskError, Time: at(c.min), Device: c.device, Key: fmt.Sprintf("evt|%d", c.rec)}}
		nameWindowsEventDisks(evs, marks, sightings, at(40))
		if evs[0].Device != c.want || evs[0].External != c.external {
			t.Errorf("%s: %q external=%v, want %q", c.name, evs[0].Device, evs[0].External, c.want)
		}
	}

	// No start in the log: only what was read just now counts.
	evs := []protocol.CriticalEvent{{Kind: protocol.EventDiskError, Time: at(20), Device: `\Device\Harddisk1\DR1`, Key: "evt|5"}}
	unknownBoot := []DiskSighting{{Last: diskReading{At: at(40)}, Disks: map[string]KnownDisk{"1/1": hdd}}}
	nameWindowsEventDisks(evs, nil, unknownBoot, at(41))
	if !strings.Contains(evs[0].Device, "Example HDD") {
		t.Errorf("no start in the log: %q", evs[0].Device)
	}
	evs[0].Device = `\Device\Harddisk1\DR1`
	nameWindowsEventDisks(evs, nil, unknownBoot, at(59))
	if evs[0].Device != "Disk 1"+unsure {
		t.Errorf("old reading without a known boot used: %q", evs[0].Device)
	}
}

func TestMergeDeviceObjects(t *testing.T) {
	d := func(id, letters string) KnownDisk { return KnownDisk{Name: id + letters, ID: id, Letters: letters} }
	old := DiskSighting{Boot: "a", First: diskReading{At: time.Unix(1, 0)}, Disks: map[string]KnownDisk{"0/0": d("ssd", "C:"), "1/1": d("reader", "D:"), "2/2": d("stick", "")}}
	got, ok := mergeDeviceObjects(old, DiskSighting{Boot: "a", Disks: map[string]KnownDisk{"0/0": d("ssd", "C:"), "1/1": d("reader", ""), "2/2": d("other", ""), "3/3": d("new", "")}})
	if !ok || !got.First.At.Equal(old.First.At) || len(got.Disks) != 4 || got.Disks["1/1"].Letters != "D:" || got.Disks["1/1"].Ambiguous || !got.Disks["2/2"].Ambiguous {
		t.Errorf("merged: %+v", got)
	}
	if got, _ = mergeDeviceObjects(got, old); !got.Disks["2/2"].Ambiguous || got.Disks["3/3"].ID != "new" {
		t.Errorf("merged again: %+v", got)
	}
	if _, ok := mergeDeviceObjects(old, DiskSighting{Boot: "b"}); ok {
		t.Error("different boots merged")
	}
}

func TestParseStorageDescriptor(t *testing.T) {
	desc := func(vendor, product, serial string, bus uint32) []byte {
		b := make([]byte, 40)
		put := func(at int, s string) {
			binary.LittleEndian.PutUint32(b[at:], uint32(len(b)))
			b = append(append(b, s...), 0)
		}
		put(12, vendor)
		put(16, product)
		put(24, serial)
		binary.LittleEndian.PutUint32(b[28:], bus)
		return b
	}
	for _, c := range []struct {
		desc     []byte
		system   bool
		letters  []string
		want     string
		external bool
	}{
		{desc("ATA", "Example SSD 500GB   ", "  S1", 11), true, []string{"C:"}, "Example SSD 500GB (system disk, SATA, C:, serial S1)", false},
		{desc("NVMe", "Example NVMe", "0025_3851_0140_ABCD.", 17), false, nil, "Example NVMe (NVMe)", false},
		{desc("Intenso", "Speed Line", "123", 7), false, []string{"E:", "F:"}, "Intenso Speed Line (USB, E:, F:, serial 123)", true},
		{desc("", "USB system", "", 7), true, nil, "USB system (system disk, USB)", false},
		{desc("", "Bad serial", "\x01\x02", 11), false, nil, "Bad serial (SATA)", false},
	} {
		d, ok := parseStorageDescriptor(c.desc)
		if k := d.known(c.system, c.letters); !ok || k.Name != c.want || k.External != c.external {
			t.Errorf("%q external=%v, want %q", k.Name, k.External, c.want)
		}
	}
	reader := desc("Realtek", "PCIE Card Reader", "", 1)
	reader[10] = 1
	if d, _ := parseStorageDescriptor(reader); !d.known(false, nil).External {
		t.Error("card reader not external")
	}
	if _, ok := parseStorageDescriptor(make([]byte, 8)); ok {
		t.Error("short descriptor accepted")
	}
}
