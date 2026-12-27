package agent

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// Windows part of the disk identification without system calls. The system
// log names disks \Device\Harddisk1\DR4: Harddisk1 is the disk number, which
// is reused, DR4 the device object, whose number Windows counts up for every
// disk that appears until the next boot.

// bootMark is a "the operating system started" event of the system log.
type bootMark struct {
	rec int64 // record number
	at  time.Time
}

func (m bootMark) id() string { return fmt.Sprintf("%d|%d", m.rec, m.at.Unix()) }

// bootMarksQuery selects the starts of Windows (Kernel-General 12).
const bootMarksQuery = "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]"

// parseBootMarks returns the starts in the order of the log.
func parseBootMarks(out string) ([]bootMark, error) {
	var x evtXML
	if err := decodeEvtXML(out, &x); err != nil {
		return nil, err
	}
	var marks []bootMark
	for _, e := range x.Events {
		if at, err := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime); err == nil {
			marks = append(marks, bootMark{e.System.EventRecordID, at})
		}
	}
	slices.SortFunc(marks, func(a, b bootMark) int { return int(a.rec - b.rec) })
	return marks, nil
}

// eventBoot returns the boot an event belongs to. Record number and time must
// agree: events of a start can be logged before its mark.
func eventBoot(marks []bootMark, rec int64, at time.Time) (string, bool) {
	const margin = 30 * time.Second
	for i, m := range slices.Backward(marks) {
		if rec < m.rec {
			continue
		}
		if at.Before(m.at) || (i+1 < len(marks) && !at.Before(marks[i+1].at.Add(-margin))) {
			return "", false
		}
		return m.id(), true
	}
	return "", false
}

var harddiskRe = regexp.MustCompile(`(?i)\\Device\\Harddisk(\d+)\\DR(\d+)\b`)

// diskObject returns the key of a disk device object ("1/4") and its number.
func diskObject(path string) (key, number string) {
	if m := harddiskRe.FindStringSubmatch(path); m != nil {
		return m[1] + "/" + m[2], m[1]
	}
	return "", ""
}

var harddiskNumberRe = regexp.MustCompile(`(?i)\\Device\\Harddisk(\d+)`)

// nameWindowsEventDisks replaces the device objects of disk errors with
// readable names and flags those of USB/removable disks.
func nameWindowsEventDisks(events []protocol.CriticalEvent, marks []bootMark, sightings []DiskSighting, now time.Time) {
	for i := range events {
		e := &events[i]
		m := harddiskNumberRe.FindStringSubmatch(e.Device)
		if e.Kind != protocol.EventDiskError || m == nil {
			continue
		}
		var known *KnownDisk
		key, _ := diskObject(e.Device)
		boot, ok := eventBoot(marks, recordNo(e.Key), e.Time)
		for _, s := range sightings {
			// Without any start in the log all of it belongs to this boot, but
			// only the disks just read do for certain.
			if (ok && s.Boot == boot) || (len(marks) == 0 && s.Boot == "" && now.Sub(s.Last.At) < 5*time.Minute) {
				if k, found := s.Disks[key]; found && !k.Ambiguous {
					known = &k
				}
			}
		}
		setEventDisk(e, "Disk "+m[1], known)
	}
}

// mergeDeviceObjects adds a later reading of the same boot. Device object
// numbers are not reused within a boot, so disks that are gone stay known.
func mergeDeviceObjects(old, s DiskSighting) (DiskSighting, bool) {
	if old.Boot != s.Boot {
		return old, false
	}
	if s.Boot == "" { // boot not known: only the latest reading counts
		return s, true
	}
	disks := map[string]KnownDisk{}
	for key, k := range old.Disks {
		disks[key] = k
	}
	for key, k := range s.Disks {
		o, ok := disks[key]
		switch {
		case ok && (o.Ambiguous || o.ID != k.ID):
			k.Ambiguous = true
		case ok && k.Letters == "" && o.Letters != "":
			k = o // the card or volume is gone: keep its letter
		}
		disks[key] = k
	}
	s.First, s.Disks = old.First, disks
	return s, true
}

// storageDescriptor holds what the agent needs of a STORAGE_DEVICE_DESCRIPTOR.
type storageDescriptor struct {
	model, serial string
	bus           uint32
	removable     bool
}

// nvmeEUIRe matches what Windows reports as the serial number of NVMe disks:
// their EUI-64, not the serial number on the label.
var nvmeEUIRe = regexp.MustCompile(`^[0-9A-Fa-f]{4}(_[0-9A-Fa-f]{4})+\.?$`)

func parseStorageDescriptor(b []byte) (storageDescriptor, bool) {
	if len(b) < 32 {
		return storageDescriptor{}, false
	}
	text := func(at int) string {
		o := int(binary.LittleEndian.Uint32(b[at:]))
		if o <= 0 || o >= len(b) {
			return ""
		}
		s, _, _ := strings.Cut(string(b[o:]), "\x00")
		if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
			return ""
		}
		return strings.TrimSpace(s)
	}
	d := storageDescriptor{serial: text(24), bus: binary.LittleEndian.Uint32(b[28:]), removable: removableMedia(b)}
	vendor := text(12)
	if vendor == "ATA" || vendor == "NVMe" { // the kind of disk, not its vendor
		vendor = ""
	}
	d.model = strings.TrimSpace(vendor + " " + text(16))
	if nvmeEUIRe.MatchString(d.serial) {
		d.serial = ""
	}
	return d, true
}

// known describes the disk for events.
func (d storageDescriptor) known(system bool, letters []string) KnownDisk {
	return KnownDisk{
		Name:     diskName(d.model, system, busNames[uint16(d.bus)], letters, d.serial),
		External: !system && (d.removable || d.bus == 7 || d.bus == 12 || d.bus == 13), // USB, SD, MMC
		ID:       fmt.Sprintf("%s|%s|%d", d.model, d.serial, d.bus),
		Letters:  strings.Join(letters, " "),
	}
}
