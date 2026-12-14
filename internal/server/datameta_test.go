package server

import (
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

func TestSectionMetas(t *testing.T) {
	for sec, want := range map[int]string{900: "15 min", 3600: "1 h", 4 * 3600: "4 h", 5400: "1.5 h", 12 * 3600: "12 h", 3 * 86400: "3 days"} {
		if got := every(sec); got != want {
			t.Errorf("every(%d) = %q, want %q", sec, got, want)
		}
	}
	now := time.Now()
	cfg := protocol.AgentConfig{CheckinIntervalSec: 900, Intervals: map[string]int{protocol.CollectSystem: 12 * 3600, protocol.CollectSMART: 4 * 3600}}
	snaps := map[string]*store.Snapshot{
		protocol.CollectSystem: {CollectedAt: now.Add(-time.Hour)},
		protocol.CollectSMART:  {CollectedAt: now.Add(-5 * time.Hour)},
	}
	m := sectionMetas(&store.Device{}, snaps, cfg, now)
	if s := m[protocol.CollectSystem]; s.Every != 12*3600 || !s.NextRun.Equal(now.Add(11*time.Hour)) || s.Pending {
		t.Errorf("system: %+v", s)
	}
	if s := m[protocol.CollectSMART]; !s.NextRun.IsZero() {
		t.Errorf("overdue smart has a next run: %+v", s)
	}
	if s := m[protocol.CollectSoftware]; s.Every != 0 || s.Snap != nil {
		t.Errorf("software: %+v", s)
	}
	m = sectionMetas(&store.Device{CollectNow: protocol.CollectSystem + "," + protocol.CollectSMART}, snaps, cfg, now)
	if s := m[protocol.CollectSystem]; !s.Pending || !s.NextRun.IsZero() {
		t.Errorf("pending: %+v", s)
	}
}

func TestHumanDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second: "less than a minute",
		time.Minute:      "1 minute",
		15 * time.Minute: "15 minutes",
		time.Hour:        "1 hour",
		47 * time.Hour:   "47 hours",
		48 * time.Hour:   "2 days",
	} {
		if got := humanDuration(d); got != want {
			t.Errorf("humanDuration(%v) = %q, want %q", d, got, want)
		}
	}
}
