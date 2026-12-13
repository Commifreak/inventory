package agent

import (
	"strconv"
	"testing"
	"time"
)

func TestParseSystemdSpan(t *testing.T) {
	for in, want := range map[string]int64{"812ms": 812, "2.345s": 2345, "1min 2.501s": 62501, "1h 2min": 3720000, "350us": 0, "1.5s": 1500} {
		if got, ok := parseSystemdSpan(in); !ok || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, ok, want)
		}
	}
	if _, ok := parseSystemdSpan("foo.service"); ok {
		t.Error("unit name parsed as span")
	}
}

func TestLinuxBootRecords(t *testing.T) {
	out := "2026-11-16T19:45:40+0100 nas systemd[1]: Startup finished in 6.023s (firmware) + 2.001s (loader) + 1.234s (kernel) + 4.100s (initrd) + 1min 8.123s (userspace) = 1min 21.481s.\n" +
		"2026-12-01T18:36:10+01:00 nas systemd[1]: Startup finished in 1.300s (kernel) + 9.700s (userspace) = 11.000s.\n"
	boots := parseStartupJournal(out)
	if len(boots) != 2 {
		t.Fatalf("boots: %+v", boots)
	}
	b := boots[0] // newest first
	if b.TotalMs != 11000 || len(b.Phases) != 2 || b.Phases[1].Name != "userspace" || b.Phases[1].Ms != 9700 {
		t.Errorf("newest: %+v", b)
	}
	if want := time.Date(2026, 12, 1, 17, 35, 59, 0, time.UTC); !b.Time.Equal(want) {
		t.Errorf("start %v, want %v", b.Time.UTC(), want)
	}
	if o := boots[1]; o.TotalMs != 81481 || len(o.Phases) != 5 || o.Phases[4].Ms != 68123 {
		t.Errorf("oldest: %+v", o)
	}
	r, ok := parseStartupFinished("Startup finished in 2.115s (kernel) + 14.282s (userspace) = 16.397s \ngraphical.target reached after 14.264s in userspace.\n")
	if !ok || r.TotalMs != 16397 {
		t.Errorf("systemd-analyze time: %+v %v", r, ok)
	}
	slow := parseBlame("     1min 2.345s apt-daily.service\n6.204s NetworkManager-wait-online.service\n 812ms snapd.service\n", 10)
	if len(slow) != 3 || slow[0].Name != "apt-daily.service" || slow[0].Ms != 62345 || slow[2].Ms != 812 || slow[1].Kind != "unit" {
		t.Errorf("blame: %+v", slow)
	}
}

func TestBootUnits(t *testing.T) {
	d := parseBlame("10.015s inventory-agent.service\n9.074s kdump-tools.service\n2.484s dev-rfkill.device\n1.2s apt-daily.service\n", 40)
	// Boot finished at 20 s; the agent restarted after a self-update and
	// apt-daily ran from its timer later.
	show := "Id=inventory-agent.service\nInactiveExitTimestampMonotonic=1900000000\n\nId=kdump-tools.service\nInactiveExitTimestampMonotonic=9000000\n\n" +
		"Id=dev-rfkill.device\nInactiveExitTimestampMonotonic=0\n\nId=apt-daily.service\nInactiveExitTimestampMonotonic=3600000000\n"
	got := bootUnits(d, show, 20000000)
	if len(got) != 1 || got[0].Name != "kdump-tools.service" {
		t.Errorf("boot units: %+v", got)
	}
}

func TestWindowsBootPerf(t *testing.T) {
	ev := func(id int, created string, data string) string {
		return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Diagnostics-Performance'/><EventID>` +
			strconv.Itoa(id) + `</EventID><TimeCreated SystemTime='` + created + `'/></System><EventData>` + data + `</EventData></Event>`
	}
	d := func(k, v string) string { return `<Data Name='` + k + `'>` + v + `</Data>` }
	out := ev(103, "2026-12-05T08:03:10.0Z", d("Name", "WSearch")+d("FriendlyName", "Windows Search")+d("TotalTime", "9000")+d("DegradationTime", "4200")) +
		ev(101, "2026-12-05T08:03:10.0Z", d("Name", `C:\Users\a\AppData\Local\Microsoft\OneDrive\OneDrive.exe`)+d("FriendlyName", "Microsoft OneDrive")+d("TotalTime", "3500")+d("DegradationTime", "1800")) +
		ev(101, "2026-12-05T08:03:11.0Z", d("Name", "OneDrive.exe")+d("FriendlyName", "Microsoft OneDrive")+d("TotalTime", "3500")+d("DegradationTime", "2500")) +
		ev(100, "2026-12-05T08:03:09.0Z", d("BootStartTime", "2026-12-05T08:00:00.0000000Z")+d("BootTime", "61000")+d("MainPathBootTime", "25000")+d("BootPostBootTime", "36000")+d("BootIsRebootAfterInstall", "false")) +
		ev(102, "2026-11-28T07:02:10.0Z", d("Name", "old.sys")+d("FriendlyName", "Old driver")+d("DegradationTime", "9000")) +
		ev(100, "2026-11-28T07:02:00.0Z", d("BootStartTime", "2026-11-28T07:00:00.0000000Z")+d("BootTime", "120000")+d("MainPathBootTime", "50000")+d("BootPostBootTime", "70000")+d("BootIsRebootAfterInstall", "true"))
	bp, err := windowsBootPerf(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(bp.Boots) != 2 || bp.Boots[0].TotalMs != 61000 || bp.Boots[0].AfterUpdate || !bp.Boots[1].AfterUpdate {
		t.Fatalf("boots: %+v", bp.Boots)
	}
	if p := bp.Boots[0].Phases; len(p) != 2 || p[0].Name != "main path" || p[0].Ms != 25000 || p[1].Ms != 36000 {
		t.Errorf("phases: %+v", p)
	}
	// Only the latest boot's degradations, merged per item, slowest first.
	want := []string{"Windows Search/service/4200", "Microsoft OneDrive/app/2500"}
	var got []string
	for _, s := range bp.Slowest {
		got = append(got, s.Name+"/"+s.Kind+"/"+strconv.FormatInt(s.Ms, 10))
		if s.Name == "Microsoft OneDrive" && s.File != "OneDrive.exe" {
			t.Errorf("file name: %q", s.File)
		}
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("slowest: %v, want %v", got, want)
	}
	if !bp.SlowestBoot.Equal(bp.Boots[0].Time) {
		t.Errorf("slowest boot %v, want the latest", bp.SlowestBoot)
	}

	// Nothing flagged for the latest boot: the latest boot with findings.
	quiet := ev(100, "2026-12-06T09:01:00.0Z", d("BootStartTime", "2026-12-06T09:00:00.0000000Z")+d("BootTime", "50000")) + out
	bp, err = windowsBootPerf(quiet)
	if err != nil {
		t.Fatal(err)
	}
	if len(bp.Boots) != 3 || len(bp.Slowest) != 2 || !bp.SlowestBoot.Equal(bp.Boots[1].Time) {
		t.Errorf("fallback: %d boots, slowest %+v of %v", len(bp.Boots), bp.Slowest, bp.SlowestBoot)
	}
	// Only the oldest boot has findings.
	old := ev(100, "2026-12-05T08:03:09.0Z", d("BootStartTime", "2026-12-05T08:00:00.0000000Z")+d("BootTime", "61000")) +
		ev(102, "2026-11-28T07:02:10.0Z", d("Name", "old.sys")+d("FriendlyName", "Old driver")+d("DegradationTime", "9000")) +
		ev(100, "2026-11-28T07:02:00.0Z", d("BootStartTime", "2026-11-28T07:00:00.0000000Z")+d("BootTime", "120000"))
	bp, _ = windowsBootPerf(old)
	if len(bp.Slowest) != 1 || bp.Slowest[0].Name != "Old driver" || !bp.SlowestBoot.Equal(bp.Boots[1].Time) {
		t.Errorf("oldest boot's findings: %+v of %v", bp.Slowest, bp.SlowestBoot)
	}
}

func TestParseWevtutilLog(t *testing.T) {
	gl := "name: Microsoft-Windows-Diagnostics-Performance/Operational\nenabled: true\ntype: Operational\nlogging:\n  logFileName: %SystemRoot%\\System32\\Winevt\\Logs\\x.evtx\n  retention: true\n  autoBackup: false\n  maxSize: 1052672\npublishing:\n  fileMax: 1\n"
	gli := "creationTime: 2023-12-08T10:00:00.000Z\nlastWriteTime: 2025-04-30T11:28:00.000Z\nfileSize: 1052672\nattributes: 32\nnumberOfLogRecords: 1734\noldestRecordNumber: 1\n"
	st := parseWevtutilLog(gl, gli)
	if st == nil || st.Enabled == nil || !*st.Enabled || !st.Retain || st.MaxBytes != 1052672 || st.FileBytes != 1052672 {
		t.Errorf("status: %+v", st)
	}
	if parseWevtutilLog("Failed to read configuration", "") != nil {
		t.Error("error text parsed")
	}
}

func TestNewestEvent(t *testing.T) {
	out := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>200</EventID><TimeCreated SystemTime="2026-12-11T22:04:05.1234567Z"/></System></Event>`
	at, id := newestEvent(out)
	if id != 200 || !at.Equal(time.Date(2026, 12, 11, 22, 4, 5, 123456700, time.UTC)) {
		t.Errorf("newest event: %d at %v", id, at)
	}
	if at, id := newestEvent(""); !at.IsZero() || id != 0 {
		t.Errorf("empty log: %d at %v", id, at)
	}
}
