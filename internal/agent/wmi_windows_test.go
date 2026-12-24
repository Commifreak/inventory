package agent

import (
	"testing"

	"github.com/yusufpapurcu/wmi"
)

// The codes must arrive without looking at the localized message.
func TestWMIErrorCode(t *testing.T) {
	var out []struct{ Name string }
	err := wmi.QueryNamespace("SELECT Name FROM Win32_Process", &out, `root\InventoryNoSuchNamespace`)
	if c := wmiErrorCode(err); c != wbemInvalidNamespace {
		t.Errorf("unknown namespace: %#x (%v)", c, err)
	}
	// Reported while reading the result, like "not supported" without a monitor.
	err = wmi.Query("SELECT Name FROM InventoryNoSuchClass", &out)
	if c := wmiErrorCode(err); c != 0x80041010 { // WBEM_E_INVALID_CLASS
		t.Errorf("unknown class: %#x (%v)", c, err)
	}
	// With or without a monitor on this machine.
	if _, err := windowsDisplays(); err != nil {
		t.Errorf("windowsDisplays: %v", err)
	}
}
