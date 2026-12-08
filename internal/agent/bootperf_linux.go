package agent

import (
	"context"
	"strconv"
	"strings"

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
		bp.Slowest = slowestBootUnits(ctx, parseBlame(out, 40))
	}
	if len(bp.Boots) == 0 && len(bp.Slowest) == 0 {
		return nil
	}
	return bp
}

// slowestBootUnits drops units activated after the boot finished; without
// the timestamps it keeps blame's order.
func slowestBootUnits(ctx context.Context, d []protocol.BootDelay) []protocol.BootDelay {
	fallback := d[:min(len(d), maxSlowest)]
	fin, err := runCmd(ctx, "systemctl", "show", "-p", "FinishTimestampMonotonic", "--value")
	finish, _ := strconv.ParseInt(strings.TrimSpace(fin), 10, 64)
	if err != nil || finish <= 0 || len(d) == 0 {
		return fallback
	}
	args := []string{"show", "-p", "Id,InactiveExitTimestampMonotonic"}
	for _, u := range d {
		args = append(args, u.Name)
	}
	show, err := runCmd(ctx, "systemctl", args...)
	if err != nil {
		return fallback
	}
	return bootUnits(d, show, finish)
}
