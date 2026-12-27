package agent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// maxDiskNumber limits the disk numbers that are looked up.
const maxDiskNumber = 64

func bootMarks(ctx context.Context) ([]bootMark, error) {
	out, err := runCmd(ctx, "wevtutil", "qe", "System", "/q:"+bootMarksQuery, "/f:xml", "/c:200", "/rd:true", "/uni:true")
	if err != nil {
		return nil, err
	}
	return parseBootMarks(decodeUTF16([]byte(out)))
}

// readDisks returns the disks behind the device objects right now. It only
// asks drivers for properties: no disk is read or woken up.
func readDisks(ctx context.Context) (*DiskSighting, bool) {
	marks, err := bootMarks(ctx)
	if err != nil {
		return nil, false
	}
	s := &DiskSighting{Disks: map[string]KnownDisk{}}
	if n := len(marks); n > 0 {
		s.Boot = marks[n-1].id()
	}
	s.First = diskReading{At: time.Now()}
	s.Last = s.First
	letters, system := volumeDisks()
	for n := range maxDiskNumber {
		object := diskObjectPath(n)
		key, _ := diskObject(object)
		if key == "" {
			continue
		}
		b, err := storageProperty(`\\.\GLOBALROOT` + object)
		if err != nil {
			continue
		}
		d, ok := parseStorageDescriptor(b)
		if !ok || diskObjectPath(n) != object { // replaced meanwhile
			continue
		}
		s.Disks[key] = d.known(n == system, letters[n])
	}
	return s, len(s.Disks) > 0 && ctx.Err() == nil
}

func mergeSighting(old, s DiskSighting) (DiskSighting, bool) { return mergeDeviceObjects(old, s) }

// diskObjectPath returns the device object of a disk number
// (\Device\Harddisk1\DR4), "" if there is none.
func diskObjectPath(number int) string {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf("PhysicalDrive%d", number))
	if err != nil {
		return ""
	}
	var buf [512]uint16
	if _, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf))); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

// volumeDisks returns the drive letters by disk number and the number of the
// system disk (-1 = unknown, e.g. a volume across several disks).
func volumeDisks() (map[int][]string, int) {
	letters, system := map[int][]string{}, -1
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return letters, system
	}
	sysLetter := strings.ToUpper(os.Getenv("SystemDrive"))
	if sysLetter == "" {
		sysLetter = "C:"
	}
	for i := range 26 {
		if mask&(1<<i) == 0 {
			continue
		}
		letter := string(rune('A'+i)) + ":"
		root, _ := windows.UTF16PtrFromString(letter + `\`)
		if t := windows.GetDriveType(root); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
			continue
		}
		n, ok := volumeDisk(letter)
		if !ok {
			continue
		}
		letters[n] = append(letters[n], letter)
		if letter == sysLetter {
			system = n
		}
	}
	return letters, system
}

func volumeDisk(letter string) (int, bool) {
	const ioctlStorageGetDeviceNumber, fileDeviceDisk = 0x2D1080, 7
	h, err := openDevice(`\\.\` + letter)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var num struct{ deviceType, number, partition uint32 }
	var n uint32
	if err := windows.DeviceIoControl(h, ioctlStorageGetDeviceNumber, nil, 0, (*byte)(unsafe.Pointer(&num)), uint32(unsafe.Sizeof(num)), &n, nil); err != nil || num.deviceType != fileDeviceDisk {
		return 0, false
	}
	return int(num.number), true
}
