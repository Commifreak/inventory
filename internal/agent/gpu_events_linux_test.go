package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestKernelGPUEvents(t *testing.T) {
	ts := time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)
	recs := []kmsg{
		{t: ts, msg: "amdgpu 0000:03:00.0: amdgpu: ring gfx_0.0.0 timeout, signaled seq=1234, emitted seq=1236", src: "journal"},
		{t: ts.Add(time.Second), msg: "amdgpu 0000:03:00.0: amdgpu: GPU reset begin!", src: "journal"},
		{t: ts.Add(2 * time.Hour), msg: "NVRM: Xid (PCI:0000:01:00): 79, pid=1234, GPU has fallen off the bus.", src: "journal"},
		{t: ts.Add(3 * time.Hour), msg: "i915 0000:00:02.0: [drm] GPU HANG: ecode 12:1:85dffffb, in Xorg [1234]", src: "journal"},
		{t: ts.Add(4 * time.Hour), msg: "amdgpu 0000:03:00.0: amdgpu: SMU is initialized successfully!", src: "journal"},
	}
	evs := parseKernelRecords(recs, nil)
	if len(evs) != 3 {
		t.Fatalf("events: %+v", evs)
	}
	if e := evs[0]; e.Kind != protocol.EventGPUError || e.Device != "amdgpu 0000:03:00.0" || !strings.Contains(e.Message, "+1 similar") {
		t.Errorf("amdgpu: %+v", e)
	}
	if e := evs[1]; e.Device != "Xid (PCI:0000:01:00)" || !strings.Contains(e.Message, "fallen off the bus") {
		t.Errorf("nvidia: %+v", e)
	}
	if e := evs[2]; e.Device != "i915 0000:00:02.0" {
		t.Errorf("i915: %+v", e)
	}
}
