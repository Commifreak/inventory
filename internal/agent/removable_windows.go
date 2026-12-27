package agent

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// diskRemovable reports whether Windows treats a disk as removable media:
// USB sticks and card readers, also built-in ones on PCIe/SCSI and without a
// card (USB hard disks do not count, they are known by their bus).
func diskRemovable(number int) bool {
	desc, err := diskDescriptor(number)
	return err == nil && removableMedia(desc)
}

// diskDescriptor reads the STORAGE_DEVICE_DESCRIPTOR of a disk; it needs no
// access rights.
func diskDescriptor(number int) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, number))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	const ioctlStorageQueryProperty = 0x2D1400
	var query [12]byte // STORAGE_PROPERTY_QUERY: StorageDeviceProperty, PropertyStandardQuery
	var desc [1024]byte
	var n uint32
	if err := windows.DeviceIoControl(h, ioctlStorageQueryProperty, (*byte)(unsafe.Pointer(&query)), uint32(len(query)), &desc[0], uint32(len(desc)), &n, nil); err != nil {
		return nil, err
	}
	return desc[:n], nil
}
