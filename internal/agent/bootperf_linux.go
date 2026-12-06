package agent

import (
	"context"

	"github.com/commifreak/inventory/internal/protocol"
)

// linuxBootPerf reports the boots systemd measured (journal, up to 90 days;
// without a persistent journal only the current one) and the units that
// took longest to start in the current boot.
func linuxBootPerf(ctx context.Context) *protocol.BootPerf {
	if !hasCmd("systemd-analyze") {
		return nil
	}
	bp := &protocol.BootPerf{}
	if hasCmd("journalctl") {
		if out, err := runCmd(ctx, "journalctl", "-q", "--no-pager", "-o", "short-iso", "_PID=1", "MESSAGE_ID="+sdStartupFinished, "--since=-90d"); err == nil {
			bp.Boots = parseStartupJournal(out)
		}
	}
	if len(bp.Boots) == 0 {
		// Fails while the boot is not finished yet.
		if out, err := runCmd(ctx, "systemd-analyze", "time"); err == nil {
			if r, ok := parseStartupFinished(out); ok {
				r.Time = BootTime()
				bp.Boots = []protocol.BootRecord{r}
			}
		}
	}
	if out, err := runCmd(ctx, "systemd-analyze", "blame", "--no-pager"); err == nil {
		bp.Slowest = parseBlame(out)
	}
	if len(bp.Boots) == 0 && len(bp.Slowest) == 0 {
		return nil
	}
	return bp
}
