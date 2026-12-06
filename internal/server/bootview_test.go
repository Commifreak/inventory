package server

import (
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestBootView(t *testing.T) {
	now := time.Now()
	boots := []protocol.BootRecord{{Time: now, TotalMs: 50100}, {Time: now.AddDate(0, 0, -20), TotalMs: 117838}}
	slow := []protocol.BootDelay{{Name: "Windows Search", Kind: "service", Ms: 4200}}

	// Latest boot flagged (old agents send no slowest_boot).
	v := bootView(&protocol.BootPerf{Boots: boots, Slowest: slow}, protocol.OSWindows)
	if v.SlowestFrom != "" || v.NoneHint != "" || len(v.Slowest) != 1 {
		t.Errorf("latest: %+v", v)
	}
	// Findings of an earlier boot.
	v = bootView(&protocol.BootPerf{Boots: boots, Slowest: slow, SlowestBoot: boots[1].Time}, protocol.OSWindows)
	if !strings.HasPrefix(v.SlowestFrom, "From the boot on "+fmtTime(boots[1].Time)+" (1 min 58 s)") {
		t.Errorf("earlier boot: %q", v.SlowestFrom)
	}
	// Nothing flagged at all.
	v = bootView(&protocol.BootPerf{Boots: boots}, protocol.OSWindows)
	if v.NoneHint == "" || len(v.Slowest) != 0 {
		t.Errorf("nothing flagged: %+v", v)
	}
	// Linux: blame of the current boot, no Windows hints.
	v = bootView(&protocol.BootPerf{Boots: boots}, protocol.OSLinux)
	if v.NoneHint != "" || v.SlowestFrom != "" {
		t.Errorf("linux: %+v", v)
	}
}
