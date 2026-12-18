package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

var drmConnector = regexp.MustCompile(`^card\d+-(.+)$`)

// linuxDisplays lists the connected DRM connectors that have an EDID
// (sys is /sys, relocatable for tests).
func linuxDisplays(sys string) []protocol.Display {
	dirs, _ := filepath.Glob(filepath.Join(sys, "class/drm/card*-*"))
	var out []protocol.Display
	for _, dir := range dirs {
		m := drmConnector.FindStringSubmatch(filepath.Base(dir))
		if m == nil {
			continue
		}
		if st, _ := os.ReadFile(filepath.Join(dir, "status")); strings.TrimSpace(string(st)) != "connected" {
			continue
		}
		conn, builtIn := connectorName(m[1])
		if conn == "virtual" || strings.HasPrefix(m[1], "Writeback") {
			continue
		}
		// Without an EDID there is usually no display at all: server
		// graphics (BMC/VGA) report their output as connected.
		raw, err := os.ReadFile(filepath.Join(dir, "edid"))
		if err != nil {
			continue
		}
		d, err := parseEDID(raw)
		if err != nil {
			continue
		}
		d.Connection, d.BuiltIn = conn, builtIn
		out = append(out, d)
	}
	return out
}
