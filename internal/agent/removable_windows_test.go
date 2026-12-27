package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiskDescriptor(t *testing.T) {
	n, ok := systemDiskNumber()
	if !ok {
		t.Skip("system disk unknown")
	}
	desc, err := storageProperty(fmt.Sprintf(`\\.\PhysicalDrive%d`, n))
	if err != nil || len(desc) < 36 {
		t.Fatalf("descriptor of disk %d: %d bytes, %v", n, len(desc), err)
	}
	if removableMedia(desc) {
		t.Errorf("system disk %d reported as removable", n)
	}
	if _, s := volumeDisks(); s != n {
		t.Errorf("system disk by volume %d, by storage API %d", s, n)
	}
	s, ok := readDisks(context.Background())
	if !ok || s.Boot == "" {
		t.Fatalf("disks not read: %+v", s)
	}
	t.Logf("%+v", *s)
	key, _ := diskObject(diskObjectPath(n))
	if k := s.Disks[key]; k.External || !strings.Contains(k.Name, "system disk") {
		t.Errorf("system disk %s: %+v", key, k)
	}
}

// The identification relies on Windows never reusing the number of a device
// object (DR4) within a boot: attach, detach and swap virtual disks.
func TestDeviceObjectNumbersNotReused(t *testing.T) {
	// diskpart finds an attached disk only by its long path (not RUNNER~1).
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	diskpart := func(lines ...string) error {
		script := filepath.Join(dir, "script.txt")
		if err := os.WriteFile(script, []byte(strings.Join(lines, "\r\n")+"\r\nexit\r\n"), 0o600); err != nil {
			return err
		}
		if out, err := exec.Command("diskpart", "/s", script).CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	objects := func() map[string]bool {
		m := map[string]bool{}
		for n := range maxDiskNumber {
			if p := diskObjectPath(n); p != "" {
				m[p] = true
			}
		}
		return m
	}
	before := objects()
	seen := map[string]int{}
	for i := range 4 {
		vhd := filepath.Join(dir, fmt.Sprintf("disk%d.vhd", i%2))
		script := []string{"select vdisk file=\"" + vhd + "\"", "attach vdisk"}
		if i < 2 {
			script = []string{"create vdisk file=\"" + vhd + "\" maximum=16 type=expandable", "attach vdisk"}
		}
		if err := diskpart(script...); err != nil {
			if i > 0 {
				t.Fatalf("attach again: %v", err)
			}
			t.Skipf("virtual disks not available: %v", err)
		}
		var object string
		for range 50 {
			for p := range objects() {
				if !before[p] {
					object = p
				}
			}
			if object != "" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		s, _ := readDisks(context.Background())
		key, _ := diskObject(object)
		t.Logf("attached %s: %s %+v", filepath.Base(vhd), object, s.Disks[key])
		if err := diskpart("select vdisk file=\""+vhd+"\"", "detach vdisk"); err != nil {
			t.Logf("diskpart detach: %v", err)
			if out, err := exec.Command("powershell", "-NoProfile", "-Command", "Dismount-DiskImage -ImagePath '"+vhd+"'").CombinedOutput(); err != nil {
				t.Errorf("detach: %v: %s", err, out)
			}
		}
		for range 50 { // gone?
			if !objects()[object] {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if object == "" || s.Disks[key].ID == "" {
			t.Fatalf("attached disk not found (%q)", object)
		}
		if j, ok := seen[object]; ok {
			t.Errorf("%s of attachment %d used again by attachment %d", object, j, i)
		}
		seen[object] = i
	}
}
