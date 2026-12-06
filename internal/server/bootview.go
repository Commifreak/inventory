package server

import (
	"fmt"
	"slices"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// BootView prepares the boot performance card.
type BootView struct {
	Last        protocol.BootRecord
	Phases      string // "main path 25 s · post boot 36 s"
	Median      string // of the listed boots
	Count       int
	Trend       trend
	Slowest     []BootDelayView
	SlowestHint string
	FastStartup bool
	Windows     bool
}

type BootDelayView struct {
	Name, Kind, Time string
}

// fmtMs formats a duration in milliseconds ("850 ms", "4.2 s", "1 min 21 s").
func fmtMs(ms int64) string {
	switch {
	case ms < 1000:
		return fmt.Sprintf("%d ms", ms)
	case ms < 60000:
		return fmt.Sprintf("%.1f s", float64(ms)/1000)
	}
	return fmt.Sprintf("%d min %d s", ms/60000, (ms%60000+500)/1000)
}

func bootView(bp *protocol.BootPerf, family string) *BootView {
	if bp == nil || (len(bp.Boots) == 0 && len(bp.Slowest) == 0) {
		return nil
	}
	v := &BootView{Windows: family == protocol.OSWindows, FastStartup: bp.FastStartup != nil && *bp.FastStartup, Count: len(bp.Boots)}
	if len(bp.Boots) > 0 {
		v.Last = bp.Boots[0]
		var parts []string
		for _, p := range v.Last.Phases {
			parts = append(parts, p.Name+" "+fmtMs(p.Ms))
		}
		v.Phases = strings.Join(parts, " · ")
		totals := make([]int64, 0, len(bp.Boots))
		for _, b := range bp.Boots {
			totals = append(totals, b.TotalMs)
		}
		slices.Sort(totals)
		v.Median = fmtMs(totals[len(totals)/2])
		v.Trend = trend{Name: "Boot duration", Unit: "s", MinSpan: 10}
		for i := len(bp.Boots) - 1; i >= 0; i-- {
			b := bp.Boots[i]
			v.Trend.Points = append(v.Trend.Points, trendPoint{T: b.Time, V: float64(b.TotalMs/100) / 10})
		}
	}
	for _, d := range bp.Slowest {
		v.Slowest = append(v.Slowest, BootDelayView{Name: d.Name, Kind: d.Kind, Time: fmtMs(d.Ms)})
	}
	if v.Windows {
		v.SlowestHint = "What Windows flagged as slowing down the latest measured boot, with the delay it caused."
	} else {
		v.SlowestHint = "Units that took longest to start in the current boot (systemd-analyze blame); they partly start in parallel."
	}
	return v
}
