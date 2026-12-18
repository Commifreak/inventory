package server

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// sectionMeta describes how old a device tab's data is and when new data
// comes.
type sectionMeta struct {
	Snap    *store.Snapshot
	Every   int       // collector interval in seconds; <= 0: disabled
	Pending bool      // "Collect now" is waiting for the next check-in
	NextRun time.Time // zero: at the next check-in
}

// sectionMetas returns the meta line data per collector.
func sectionMetas(d *store.Device, snaps map[string]*store.Snapshot, cfg protocol.AgentConfig, now time.Time) map[string]sectionMeta {
	pending := strings.Split(d.CollectNow, ",")
	out := map[string]sectionMeta{}
	for _, c := range protocol.AllCollectors {
		m := sectionMeta{Snap: snaps[c], Every: cfg.Intervals[c], Pending: d.CollectNow != "" && slices.Contains(pending, c)}
		if m.Snap != nil && m.Every > 0 && !m.Pending {
			if next := m.Snap.CollectedAt.Add(time.Duration(m.Every) * time.Second); next.After(now) {
				m.NextRun = next
			}
		}
		out[c] = m
	}
	return out
}

// every formats an interval in seconds: "15 min", "4 h", "1 day".
func every(sec int) string {
	d := time.Duration(sec) * time.Second
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%d h", int(d.Hours()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1f h", d.Hours())
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

// collectionProblems lists the collectors whose latest run reported an
// error or warnings, in collector order.
func collectionProblems(snaps map[string]*store.Snapshot) []store.CollectionProblem {
	var out []store.CollectionProblem
	for _, c := range protocol.AllCollectors {
		if sn := snaps[c]; sn != nil && (sn.Error != "" || len(sn.Warnings) > 0) {
			out = append(out, store.CollectionProblem{Collector: c, Error: sn.Error, Warnings: sn.Warnings})
		}
	}
	return out
}

// problemCount counts the messages (errors and warnings) of a device.
func problemCount(ps []store.CollectionProblem) int {
	n := 0
	for _, p := range ps {
		if p.Error != "" {
			n++
		}
		n += len(p.Warnings)
	}
	return n
}

// problemSummary is the first message of a device ("smart: …"), with the
// number of further ones.
func problemSummary(ps []store.CollectionProblem) string {
	if len(ps) == 0 {
		return ""
	}
	msg := ps[0].Error
	if msg == "" {
		msg = ps[0].Warnings[0]
	}
	s := ps[0].Collector + ": " + truncate(msg, 160)
	if more := problemCount(ps) - 1; more > 0 {
		s += fmt.Sprintf(" (+%d more)", more)
	}
	return s
}
