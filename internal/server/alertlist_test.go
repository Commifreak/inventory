package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

func TestEventItem(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 44, 0, 0, time.Local)
	for _, c := range []struct {
		kind, msg string
		want      alertItem
	}{
		{protocol.EventAutostartAdded, `New autostart entry: ChatApp (HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run, user:PC-1\Alex) – "C:\ChatApp\ChatApp.exe" --start (x) – y`,
			alertItem{"ChatApp", "Run key · user Alex", `"C:\ChatApp\ChatApp.exe" --start (x) – y`}},
		{protocol.EventAutostartAdded, `New autostart entry: Backup (HKLM (32-bit)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run) – C:\b.exe`, alertItem{"Backup", "Run key · all users", `C:\b.exe`}},
		{protocol.EventAutostartAdded, `New autostart entry: Update Service (UpdSvc) (Service) – "C:\Program Files (x86)\u.exe"`, alertItem{"Update Service (UpdSvc)", "Service", `"C:\Program Files (x86)\u.exe"`}},
		{protocol.EventAutostartAdded, `New autostart entry: \Update Task (Scheduled task (at logon))`, alertItem{`\Update Task`, "Scheduled task (at logon)", ""}},
		{protocol.EventAutostartAdded, `New autostart entry: Tool (Startup folder, user:DOM\Kim) – C:\t.lnk`, alertItem{"Tool", `Startup folder · user DOM\Kim`, `C:\t.lnk`}},
		{protocol.EventAutostartAdded, "New autostart entry: Plain", alertItem{"Plain", "", ""}},
		{protocol.EventSoftwareInstalled, `New software: 7-Zip 26.06 (x64) (Igor Pavlov)`, alertItem{"7-Zip 26.06 (x64)", "Igor Pavlov", ""}},
		{protocol.EventSoftwareInstalled, `New software: Launcher 0.139.0 (Games, Inc.), user:PC-1\Alex`, alertItem{"Launcher 0.139.0", "Games, Inc. · user Alex", ""}},
		{protocol.EventSoftwareInstalled, `New software: Backup (remove only) 2.5.32`, alertItem{"Backup (remove only) 2.5.32", "", ""}},
		{protocol.EventMalware, `Microsoft Defender detected Virus:DOS/EICAR_Test_File (severe) – quarantined: containerfile:_C:\d\eicar.zip, C:\d\eicar.zip->(Zip), C:\d\eicar.zip->eicar.com`,
			alertItem{"Virus:DOS/EICAR_Test_File", "severe · quarantined · 2026-12-20 12:44", `C:\d\eicar.zip`}},
		{protocol.EventAdminAdded, `New local administrator: PC-1\Kim`, alertItem{`PC-1\Kim`, "", ""}},
		{protocol.EventDefenderExclusion, `New Microsoft Defender exclusion: path: C:\x`, alertItem{`path: C:\x`, "", ""}},
		{protocol.EventDeviceEnrolled, `New device enrolled: PC-1 (windows/amd64, agent 1.4.0) with token "Default" from 192.0.2.1 – signed in: PC-1\Alex (Console, active)`,
			alertItem{"PC-1", `windows/amd64, agent 1.4.0 · token "Default" from 192.0.2.1 · signed in: PC-1\Alex (Console, active) · 2026-12-20 12:44`, ""}},
		{protocol.EventDeviceEnrolled, `Device re-enrolled (agent installed again): PC-1 (linux/arm64, agent 1.4.0) with token "Default" from 192.0.2.1`,
			alertItem{"PC-1", `agent installed again · linux/arm64, agent 1.4.0 · token "Default" from 192.0.2.1 · 2026-12-20 12:44`, ""}},
		{protocol.EventPolicyReapplied, "Policy re-applied: Fast startup – it had been changed back; the agent set it to Off again.", alertItem{"Fast startup", "it had been changed back; the agent set it to Off again.", ""}},
		{protocol.EventGPUError, "Graphics driver hang (+5 similar)", alertItem{"Graphics driver hang (+5 similar)", "2026-12-20 12:44", ""}},
	} {
		if got := eventItem(store.Event{Kind: c.kind, Message: c.msg, Time: at}, "pc-1"); got != c.want {
			t.Errorf("%s\n got %+v\nwant %+v", c.msg, got, c.want)
		}
	}
}

func TestGroupedItems(t *testing.T) {
	r, _ := eventRuleFor("gpu_errors")
	at := time.Date(2026, 12, 20, 17, 28, 0, 0, time.Local)
	ev := func(m string, min int) store.Event {
		return store.Event{Kind: r.kind, Message: m, Time: at.Add(-time.Duration(min) * time.Minute)}
	}
	got := r.items([]store.Event{ev("Driver hang (+5 similar)", 0), ev("Other crash (+1 similar)", 1), ev("Driver hang (+2 similar)", 2), ev("Driver hang", 3)}, "")
	want := []alertItem{{"Driver hang", "3× · latest 2026-12-20 17:28", ""}, {"Other crash (+1 similar)", "2026-12-20 17:27", ""}}
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}

// Rules with entries: the mail lists at most ten, links to the rest,
// and Telegram stays within its limit.
func TestAlertLists(t *testing.T) {
	s, _, _ := newTestServer(t)
	s.cfg.BaseURL = "https://inventory.example.com"
	d := &store.Device{ID: "dev1", Hostname: "PC-1", LastSeenAt: time.Now()}
	r, _ := eventRuleFor("software_installed")
	var evs []store.Event
	for i := range 12 {
		evs = append(evs, store.Event{Kind: r.kind, Message: fmt.Sprintf("New software: <App> %d.0 (Example Org)", i+1)})
	}
	l := r.newEventList(evs, 15, 168, d.Hostname)
	a := store.Alert{ID: 7, Rule: r.rule, Severity: SevWarning, Message: "raw message", OpenedAt: time.Date(2026, 12, 20, 8, 19, 0, 0, time.Local)}
	m := s.alertMail(t.Context(), d, alertChanges{updated: []store.Alert{a}, lists: map[int64]*alertList{7: l}})
	for _, w := range []string{"12 newly installed programs since the last notification:", "&lt;App&gt; 10.0", "Example Org", `href="https://inventory.example.com/devices/dev1?tab=events"`, "+2 more",
		"15 in the last 7 days · alert open since 2026-12-20 08:19"} {
		if !strings.Contains(m.HTML, w) {
			t.Errorf("mail lacks %q", w)
		}
	}
	if strings.Contains(m.HTML, "11.0") || strings.Contains(m.HTML, "raw message") || !strings.Contains(m.Text, "  - <App> 10.0\n    Example Org\n  +2 more\n") {
		t.Errorf("mail list:\n%s", m.Text)
	}

	ca := channelAlert{State: "new_events", Title: "New software installed", Severity: SevWarning, Message: "raw message", list: l}
	msg := channelMessage{Instance: "Inv", Device: &channelDevice{Name: "PC-1", URL: "https://x/devices/d1"}, Alerts: []channelAlert{ca}}
	if txt := telegramText(msg); !strings.Contains(txt, "\n• <b>&lt;App&gt; 1.0</b> – Example Org\n") || !strings.Contains(txt, "\n15 in the last 7 days\n") {
		t.Errorf("telegram:\n%s", txt)
	}
	long := &alertList{Lead: "Many", Items: []alertItem{}}
	for range 30 {
		long.Items = append(long.Items, alertItem{strings.Repeat("n", 300), strings.Repeat("i", 300), strings.Repeat("c", 900)})
	}
	ca.list = long
	for range 20 {
		msg.Alerts = append(msg.Alerts, ca)
	}
	if txt := telegramText(msg); len(txt) > 4096 || !strings.Contains(txt, "… and 29 more") {
		t.Errorf("telegram length %d", len(txt))
	}
}

func TestResolvedAndShortText(t *testing.T) {
	rc := func(hours, min float64) RuleConfig {
		return RuleConfig{Enabled: true, Params: map[string]float64{"hours": hours, "min": min}}
	}
	for _, c := range []struct {
		rule, msg string
		rc        RuleConfig
		off       bool
		want      string
	}{
		{"autostart_added", "x", rc(168, 1), false, "No new autostart entries in the last 7 days."},
		{"gpu_errors", "x", rc(24, 3), false, "Fewer than 3 graphics driver crashes in the last 24 hours."},
		{"autostart_added", "x", rc(168, 1), true, "The alert rule was turned off."},
		{"updates_failed", "2 update(s) failed: A (0x1); B (0x2)", RuleConfig{}, false, "Was: 2 failed updates."},
		{"firewall_off", "Firewall is off: Public.", RuleConfig{}, false, "Was: Firewall is off: Public."},
	} {
		if got := resolvedText(store.Alert{Rule: c.rule, Message: c.msg}, c.rc, c.off); got != c.want {
			t.Errorf("%s: %q, want %q", c.rule, got, c.want)
		}
	}
	for in, want := range map[[2]string]string{
		{"autostart_added", "2 new autostart entry/entries in the last 168 hours. New autostart entry: A (Service) – a.exe v1. x"}: "2 new autostart entries in the last 7 days.",
		{"malware_detected", "1 malware detection(s) in the last 48 hours. Microsoft Defender detected X"}:                         "1 malware detection in the last 2 days.",
		{"bluescreen", "1 bluescreen(s) in the last 168 hours. The bugcheck was: 0x0000009f (0x3)."}:                               "1 bluescreen in the last 7 days.",
		{"undervoltage", "2 undervoltage event(s) in the last 24 hours. hwmon1: Undervoltage detected!" + undervoltageNow}:         "2 undervoltage events in the last 24 hours." + undervoltageNow,
		{"disk_space", "Volume C: only 2% free."}: "Volume C: only 2% free.",
	} {
		if got := shortMessage(in[0], in[1]); got != want {
			t.Errorf("%s: %q, want %q", in[0], got, want)
		}
	}
	day := time.Date(2026, 12, 27, 6, 40, 0, 0, time.Local)
	if got := openPeriod(day, day.Add(134*time.Minute)); got != "2026-12-27 06:40 – 08:54 · open for 2 hours" {
		t.Error(got)
	}
	if got := openPeriod(day, day.AddDate(0, 0, 7)); got != "2026-12-27 06:40 – 2027-01-03 06:40 · open for 7 days" {
		t.Error(got)
	}
}

// The events the server creates store their parts, also where the message
// alone is ambiguous; without them the parsed message gives the same entry.
func TestEventInfoStored(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := t.Context()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-1", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	d, err := s.store.DeviceByID(ctx, er.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tx, err := s.store.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	auto := []protocol.AutostartItem{{Name: "Base", Location: "Service"}}
	soft := []protocol.SoftwareItem{{Name: "Base", Source: "registry"}}
	sys := protocol.SystemInfo{}
	sys.Users.Admins = []string{`PC-1\Admin`}
	sys.Security.Defender = &protocol.DefenderInfo{Exclusions: []string{}}
	for i := range 2 { // baseline, then the changes
		if i == 1 {
			auto = append(auto, protocol.AutostartItem{Name: "ChatApp", Location: run, Scope: `user:PC-1\Alex`, Command: "chat.exe"},
				protocol.AutostartItem{Name: "Odd (a) – b", Location: "Startup folder", Command: "odd.exe"})
			soft = append(soft, protocol.SoftwareItem{Name: "Launcher", Version: "1.2", Publisher: "Games, Inc.", Source: "registry", Scope: `user:PC-1\Alex`})
			sys.Users.Admins = append(sys.Users.Admins, `PC-1\Kim`)
			sys.Security.Defender.Exclusions = []string{`path: C:\x`}
			sys.Security.Defender.Detections = []protocol.ThreatDetection{{ID: "1", Time: now, Threat: "Virus:X", Severity: "severe", Status: "quarantined", Resources: []string{`file:_C:\a, b.exe`}}}
		}
		for _, err := range []error{s.autostartChanges(ctx, tx, d.ID, protocol.AutostartData{Items: auto}, now, now),
			s.softwareInstalled(ctx, tx, d, protocol.SoftwareData{Items: soft}, now, now), s.systemChanges(ctx, tx, d.ID, sys, now, now)} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	evs, err := s.store.Events(ctx, d.ID, now.Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]alertItem{}
	for _, e := range evs {
		if e.Info == nil {
			t.Errorf("no parts: %s", e.Message)
			continue
		}
		it := eventItem(e, d.Hostname)
		got[it.Name] = it
		if e.Info = nil; it.Name != "Odd (a) – b" && eventItem(e, d.Hostname) != it {
			t.Errorf("parsed %+v, stored %+v", eventItem(e, d.Hostname), it)
		}
	}
	at := now.Format("2006-01-02 15:04")
	for _, w := range []alertItem{
		{"ChatApp", "Run key · user Alex", "chat.exe"}, {"Odd (a) – b", "Startup folder", "odd.exe"}, {"Launcher 1.2", "Games, Inc. · user Alex", ""},
		{`PC-1\Kim`, "", ""}, {`path: C:\x`, "", ""}, {"Virus:X", "severe · quarantined · " + at, `C:\a, b.exe`},
	} {
		if got[w.Name] != w {
			t.Errorf("%+v, want %+v", got[w.Name], w)
		}
	}
	if len(got) != 7 { // with the enrollment
		t.Errorf("events: %+v", got)
	}
}

// Disk errors are listed per disk, with the model on Linux.
func TestDiskErrorItems(t *testing.T) {
	r, _ := eventRuleFor("disk_errors")
	at := time.Date(2026, 12, 27, 12, 43, 37, 0, time.UTC)
	reader, msg := "Disk 1 Example Card Reader (SCSI, D:)", `The driver detected a controller error on \Device\Harddisk1\DR4.`
	evs := []store.Event{{Disk: reader, Message: msg, Time: at}, {Disk: reader, Message: msg, Time: at.Add(-time.Second)},
		{Disk: "sdb", Message: "I/O error, dev sdb, sector 1 (+4 similar)", Time: at.Add(-time.Minute)},
		{Disk: "sdb", Message: "sd 1:0:0:0: [sdb] tag#29 Sense Key : Medium Error", Time: at.Add(-2 * time.Minute)},
		{Disk: "nvme0n1p2", Message: "EXT4-fs error", Time: at.Add(-time.Hour)}, {Message: "I/O error", Time: at.Add(-2 * time.Hour)}}
	nameEventDisks(evs, nil) // no SMART data
	smart, _ := json.Marshal(protocol.SmartData{Disks: []protocol.Disk{{Device: "/dev/sda", Model: "Other"}, {Device: "/dev/sdb", Model: "Example HDD", Serial: "S2"}, {Device: "/dev/nvme0", Model: "Example SSD", System: true}}})
	system := func(boot time.Time) *store.Snapshot {
		b, _ := json.Marshal(protocol.SystemInfo{OS: protocol.OSInfo{BootTime: boot}})
		return &store.Snapshot{Data: b}
	}
	old := []store.Event{{Disk: "sdb", Time: at}}
	nameEventDisks(old, map[string]*store.Snapshot{protocol.CollectSMART: {Data: smart}, protocol.CollectSystem: system(at.Add(time.Minute))})
	if old[0].Disk != "sdb" { // sdb may have been another disk before the restart
		t.Errorf("event before the restart: %q", old[0].Disk)
	}
	nameEventDisks(evs, map[string]*store.Snapshot{protocol.CollectSMART: {Data: smart}, protocol.CollectSystem: system(at.AddDate(0, 0, -1))})
	want := []alertItem{{reader, "2 errors · latest 2026-12-27 12:43", msg}, {"sdb – Example HDD", "6 errors · latest 2026-12-27 12:42", "I/O error, dev sdb, sector 1"},
		{"nvme0n1p2 – Example SSD (system disk)", "2026-12-27 11:43", "EXT4-fs error"}, {"I/O error", "2026-12-27 10:43", ""}}
	if got := r.items(evs, ""); !slices.Equal(got, want) {
		t.Errorf("items: %+v", got)
	}
	if got, want := r.text(evs[:4]), " "+reader+": "+msg+" · sdb – Example HDD: I/O error, dev sdb, sector 1"; got != want {
		t.Errorf("text: %q, want %q", got, want)
	}
}

// Mails say what, where and when – not just how many.
func TestAlertDetails(t *testing.T) {
	at := time.Date(2026, 12, 27, 12, 43, 0, 0, time.UTC)
	for rule, c := range map[string]struct {
		msg  string
		want alertItem
	}{
		"bluescreen":   {"Der Fehlercode war: 0x0000009f (0x0000000000000003, 0xffff940e0c02b870).", alertItem{Name: "Stop code 0x0000009f", Info: "2026-12-27 12:43"}},
		"oom":          {"Out of memory: Killed process 1234 (java) total-vm:100kB", alertItem{Name: "java", Info: "2026-12-27 12:43"}},
		"undervoltage": {"hwmon hwmon1: Undervoltage detected!", alertItem{Name: "hwmon hwmon1: Undervoltage detected!", Info: "2026-12-27 12:43"}},
	} {
		r, _ := eventRuleFor(rule)
		if rule != "undervoltage" {
			c.want.Code = c.msg
		}
		if got := r.items([]store.Event{{Kind: r.kind, Message: c.msg, Time: at}}, ""); !slices.Equal(got, []alertItem{c.want}) {
			t.Errorf("%s: %+v", rule, got)
		}
	}

	for want, d := range map[string]protocol.Disk{
		"Example SSD (system disk, C:, serial S1)": {Model: "Example SSD", Device: "Disk 0", Volumes: []string{"C:"}, Serial: "S1", System: true},
		"Example HDD (Disk 1, serial S2)":          {Model: "Example HDD", Device: "Disk 1", Serial: "S2"},
		"Example HDD (sdb, serial S3)":             {Model: "Example HDD", Device: "/dev/sdb", Serial: "S3"},
		"/dev/sdc":                                 {Device: "/dev/sdc"},
	} {
		if got := diskLabel(d); got != want {
			t.Errorf("disk: %q, want %q", got, want)
		}
	}
	if a, b := volumeName(protocol.Volume{Mount: "D:", Label: "Data"}), volumeName(protocol.Volume{Mount: "/"}); a != "D: (Data)" || b != "/" {
		t.Errorf("volumes: %q %q", a, b)
	}
	for want, df := range map[string]protocol.DefenderInfo{
		"Real-time protection of Microsoft Defender is off.":                 {AntivirusEnabled: true},
		"Microsoft Defender Antivirus is off.":                               {RealTimeProtection: true},
		"Microsoft Defender Antivirus and its real-time protection are off.": {},
	} {
		if got := defenderOffText(&df); got != want {
			t.Errorf("defender: %q, want %q", got, want)
		}
	}

	l := pendingList(&protocol.UpdatesData{PendingCount: 2, Pending: []protocol.PendingUpdate{{Title: "bash", Version: "5.2 → 5.3"},
		{Title: "Optional driver", Optional: true}, {Title: "Add-on X 1.0 → 1.1", Version: "1.1", Security: true}}}, at)
	if l.Lead != "2 updates pending since 2026-12-27" || !slices.Equal(l.Items, []alertItem{{Name: "Add-on X 1.0 → 1.1", Info: "security update"}, {Name: "bash", Info: "5.2 → 5.3"}}) {
		t.Errorf("pending: %+v", l)
	}

	if got := inParens(rebootReasons([]string{"Windows Update", "Component Based Servicing"})); got != " (Windows Update, Windows updates or features installed)" {
		t.Errorf("reboot: %q", got)
	}
	if got := inParens(rebootReasons([]string{"a", "b", "c", "d", "e", "f", "g"})); got != " (a, b, c, d, e, +2 more)" || inParens(rebootReasons(nil)) != "" {
		t.Errorf("reboot: %q", got)
	}
}
