package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func evtXMLRecord(prov string, id int, at string, data map[string]string) string {
	var d strings.Builder
	for k, v := range data {
		fmt.Fprintf(&d, "<Data Name='%s'>%s</Data>", k, v)
	}
	return fmt.Sprintf("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='%s'/><EventID>%d</EventID>"+
		"<TimeCreated SystemTime='%s'/><EventRecordID>1</EventRecordID></System><EventData>%s</EventData></Event>", prov, id, at, d.String())
}

func TestParseWindowsPower(t *testing.T) {
	const kg, u32, kp, tr = "Microsoft-Windows-Kernel-General", "User32", "Microsoft-Windows-Kernel-Power", "Microsoft-Windows-Power-Troubleshooter"
	recs := []string{
		// Run 1: started, slept twice, shut down from the Start menu by anna; next start hours later.
		evtXMLRecord(kg, 12, "2026-12-18T06:41:00Z", nil),
		evtXMLRecord(tr, 1, "2026-12-18T11:50:00Z", map[string]string{"SleepTime": "2026-12-18T11:02:00Z", "WakeTime": "2026-12-18T11:48:00Z"}),
		evtXMLRecord(tr, 1, "2026-12-19T06:56:00Z", map[string]string{"SleepTime": "2026-12-18T16:30:00Z", "WakeTime": "2026-12-19T06:55:00Z"}),
		evtXMLRecord(u32, 1074, "2026-12-19T17:01:50Z", map[string]string{"param1": `C:\WINDOWS\system32\winlogon.exe (PC)`, "param7": `PC\anna`}),
		evtXMLRecord(kg, 13, "2026-12-19T17:02:00Z", nil),
		// Run 2: restarted by Windows Update (next start 2 minutes later).
		evtXMLRecord(kg, 12, "2026-12-19T19:18:00Z", nil),
		evtXMLRecord(u32, 1074, "2026-12-19T22:14:00Z", map[string]string{"param1": `C:\WINDOWS\servicing\TrustedInstaller.exe (PC)`, "param7": `NT AUTHORITY\SYSTEM`}),
		evtXMLRecord(kg, 13, "2026-12-19T22:15:00Z", nil),
		// Run 3: modern standby once, then no clean shutdown (Kernel-Power 41 after the next start).
		evtXMLRecord(kg, 12, "2026-12-19T22:17:00Z", nil),
		evtXMLRecord(kp, 506, "2026-12-19T23:10:00Z", nil),
		evtXMLRecord(kp, 507, "2026-12-20T08:50:00Z", nil),
		// Run 4: running.
		evtXMLRecord(kg, 12, "2026-12-20T09:57:00Z", nil),
		evtXMLRecord(kp, 41, "2026-12-20T09:57:30Z", nil),
	}
	now := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	ss, err := parseWindowsPower(strings.Join(recs, "\n"), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 4 {
		t.Fatalf("sessions: %+v", ss)
	}
	if s := ss[0]; !s.End.IsZero() || s.EndKind != "" || s.Start.Hour() != 9 {
		t.Errorf("running: %+v", s)
	}
	if s := ss[1]; s.EndKind != "unexpected" || !s.End.IsZero() || s.SleepCount != 1 || s.SleepSeconds != int64((9*time.Hour+40*time.Minute).Seconds()) {
		t.Errorf("unexpected run: %+v", s)
	}
	if s := ss[2]; s.EndKind != "restart" || s.ByProcess != "Windows Update" || s.By != `NT AUTHORITY\SYSTEM` {
		t.Errorf("restart: %+v", s)
	}
	if s := ss[3]; s.EndKind != "shutdown" || s.ByProcess != "Start menu" || s.By != `PC\anna` || s.SleepCount != 2 || len(s.Sleeps) != 2 ||
		s.SleepSeconds != int64((46*time.Minute+14*time.Hour+25*time.Minute).Seconds()) {
		t.Errorf("shutdown: %+v", s)
	}
}

func TestBuildPowerSessionsLimits(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	start := now.Add(-48 * time.Hour)
	evs := []powerEvent{{kind: pwStart, at: start}}
	for i := range 30 { // more phases than kept
		at := start.Add(time.Duration(i) * time.Hour)
		evs = append(evs, powerEvent{kind: pwSleep, at: at, end: at.Add(10 * time.Minute)})
	}
	// A run that ended before the 30-day window is dropped.
	old := now.Add(-40 * 24 * time.Hour)
	evs = append(evs, powerEvent{kind: pwStart, at: old}, powerEvent{kind: pwStop, at: old.Add(time.Hour)})
	ss := buildPowerSessions(evs, now)
	if len(ss) != 1 || ss[0].SleepCount != 30 || len(ss[0].Sleeps) != powerMaxSleeps || ss[0].SleepSeconds != 30*600 {
		t.Fatalf("sessions: %+v", ss)
	}
	if !ss[0].Sleeps[len(ss[0].Sleeps)-1].Start.Equal(start.Add(29 * time.Hour)) {
		t.Error("the latest phases must be kept")
	}
}

func TestParseJournalBoots(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	us := func(t time.Time) int64 { return t.UnixMicro() }
	b1, e1 := now.Add(-50*time.Hour), now.Add(-30*time.Hour)
	b2, e2 := now.Add(-30*time.Hour+time.Minute), now.Add(-5*time.Hour)
	b3 := now.Add(-3 * time.Hour)
	out := fmt.Sprintf(`[{"index":-2,"boot_id":"a","first_entry":%d,"last_entry":%d},{"index":-1,"boot_id":"b","first_entry":%d,"last_entry":%d},{"index":0,"boot_id":"c","first_entry":%d,"last_entry":%d}]`,
		us(b1), us(e1), us(b2), us(e2), us(b3), us(now))
	ss := parseJournalBoots(out, now)
	if len(ss) != 3 || !ss[0].End.IsZero() || ss[1].EndKind != "" || ss[2].EndKind != "restart" {
		t.Fatalf("boots: %+v", ss)
	}
}

func TestShutdownProgram(t *testing.T) {
	for in, want := range map[string]string{`C:\WINDOWS\system32\winlogon.exe (PC)`: "Start menu", `C:\Windows\System32\MoUsoCoreWorker.exe (PC)`: "Windows Update",
		`C:\WINDOWS\system32\MoNotificationUx.exe (PC)`: "Windows Update",
		`C:\Windows\System32\shutdown.exe (PC)`:         "shutdown command", `C:\Tools\Updater.exe (PC)`: "Updater.exe", "": ""} {
		if got := shutdownProgram(in, false); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := shutdownProgram(`C:\WINDOWS\system32\winlogon.exe (PC)`, true); got != byPowerButton {
		t.Errorf("winlogon as SYSTEM: %q", got)
	}
}

// winlogon as LocalSystem is not the Start menu – recognised by the SID, the
// user name is localized: a restart (Windows setup) is "sign-in screen or
// setup", a shutdown (power button) "power button or sign-in screen".
func TestWindowsPowerSystemRestart(t *testing.T) {
	const kg, u32 = "Microsoft-Windows-Kernel-General", "User32"
	sysRestart := strings.Replace(evtXMLRecord(u32, 1074, "2026-12-20T10:18:07Z", map[string]string{"param1": `C:\WINDOWS\system32\winlogon.exe (PC)`, "param7": `NT-AUTORITÄT\SYSTEM`}),
		"</System>", "<Security UserID='S-1-5-18'/></System>", 1)
	sysShutdown := strings.Replace(evtXMLRecord(u32, 1074, "2026-12-20T19:00:00Z", map[string]string{"param1": `C:\WINDOWS\system32\winlogon.exe (PC)`, "param7": `NT-AUTORITÄT\SYSTEM`}),
		"</System>", "<Security UserID='S-1-5-18'/></System>", 1)
	xml := evtXMLRecord(kg, 12, "2026-12-20T10:16:35Z", nil) + sysRestart +
		evtXMLRecord(kg, 13, "2026-12-20T10:18:08Z", nil) + evtXMLRecord(kg, 12, "2026-12-20T10:18:22Z", nil) +
		sysShutdown + evtXMLRecord(kg, 13, "2026-12-20T19:00:05Z", nil) + evtXMLRecord(kg, 12, "2026-12-21T07:00:00Z", nil)
	ss, err := parseWindowsPower(xml, time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC))
	if err != nil || len(ss) != 3 {
		t.Fatalf("%v %+v", err, ss)
	}
	if s := ss[2]; s.EndKind != "restart" || s.ByProcess != "sign-in screen or setup" || s.By != `NT-AUTORITÄT\SYSTEM` {
		t.Errorf("setup restart: %+v", s)
	}
	if s := ss[1]; s.EndKind != "shutdown" || s.ByProcess != byPowerButton {
		t.Errorf("power button: %+v", s)
	}
}
