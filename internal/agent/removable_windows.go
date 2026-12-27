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
	desc, err := storageProperty(fmt.Sprintf(`\\.\PhysicalDrive%d`, number))
	return err == nil && removableMedia(desc)
}

// openDevice opens a device without access rights: enough to ask its driver
// for properties.
func openDevice(path string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
}

// storageProperty reads the STORAGE_DEVICE_DESCRIPTOR of a disk.
func storageProperty(path string) ([]byte, error) {
	h, err := openDevice(path)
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
