package agent

import "testing"

func TestDiskDescriptor(t *testing.T) {
	n, ok := systemDiskNumber()
	if !ok {
		t.Skip("system disk unknown")
	}
	desc, err := diskDescriptor(n)
	if err != nil || len(desc) < 36 {
		t.Fatalf("descriptor of disk %d: %d bytes, %v", n, len(desc), err)
	}
	if removableMedia(desc) {
		t.Errorf("system disk %d reported as removable", n)
	}
}
