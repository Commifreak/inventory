package agent

import (
	"strconv"
	"testing"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestWindowsGPUEvents(t *testing.T) {
	ev := func(prov string, id int, rec, data string) string {
		return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='` + prov + `'/><EventID>` + strconv.Itoa(id) +
			`</EventID><TimeCreated SystemTime='2026-12-10T19:00:00.0000000Z'/><EventRecordID>` + rec + `</EventRecordID></System><EventData>` + data +
			`</EventData><RenderingInfo Culture='de-DE'><Message>Der Anzeigetreiber amdkmdag reagiert nicht mehr und wurde wiederhergestellt.</Message></RenderingInfo></Event>`
	}
	d := func(v string) string { return "<Data>" + v + "</Data>" }
	wer := func(code string) string {
		return d("LKD_0x"+code+"_Tdr:6_IMAGE_amdkmdag.sys_Navi48_3D") + d("2") + d("LiveKernelEvent") + d("Nicht verfügbar") + d("0") + d(code) + d("ffffc0") + d("0")
	}
	out := ev("Display", 4101, "900", d("amdkmdag")+d("")) +
		ev("Windows Error Reporting", 1001, "51", wer("141")) +
		ev("Windows Error Reporting", 1001, "52", wer("1a1")) // not a GPU hang
	evs, err := ParseWindowsEvents(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("events: %+v", evs)
	}
	if e := evs[0]; e.Kind != protocol.EventGPUError || e.Device != "amdkmdag" || e.Key != "evt|900" {
		t.Errorf("4101: %+v", e)
	}
	if e := evs[1]; e.Kind != protocol.EventGPUError || e.Key != "app|51" || e.Message != "Graphics driver hang (LiveKernelEvent 141: video engine timeout) in amdkmdag.sys" {
		t.Errorf("LiveKernelEvent: %+v", e)
	}
}
