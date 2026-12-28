package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

func TestSummaryDue(t *testing.T) {
	as := AlertSettings{WeeklySummary: true, SummaryWeekday: 1, SummaryHour: 8} // Monday 08:00
	monday := time.Date(2026, 12, 14, 8, 0, 0, 0, time.Local)
	for _, c := range []struct {
		name      string
		now, last time.Time
		due       bool
	}{
		{"before the hour", monday.Add(-time.Minute), time.Time{}, false},
		{"at the hour", monday.Add(time.Minute), time.Time{}, true},
		{"already sent", monday.Add(time.Hour), monday, false},
		{"sent last week", monday.Add(time.Hour), monday.AddDate(0, 0, -7), true},
		{"server was down more than a day", monday.Add(30 * time.Hour), time.Time{}, false},
		{"later in the week", monday.AddDate(0, 0, 3), monday, false},
	} {
		if _, due := summaryDue(as, c.last, c.now); due != c.due {
			t.Errorf("%s: due=%v, want %v", c.name, due, c.due)
		}
	}
	as.WeeklySummary = false
	if _, due := summaryDue(as, time.Time{}, monday.Add(time.Minute)); due {
		t.Error("due although turned off")
	}
}

func TestReminderMode(t *testing.T) {
	for mode, want := range map[string][2]bool{RemindAll: {true, true}, RemindCritical: {false, true}, RemindNone: {false, false}} {
		as := AlertSettings{ReminderMode: mode}
		if as.reminds(SevWarning) != want[0] || as.reminds(SevCritical) != want[1] {
			t.Errorf("mode %s", mode)
		}
	}
}

// TestWeeklySummary: global recipients get all devices, an area's recipients
// only theirs; weekly channels get it too; nothing open – nothing sent.
func TestWeeklySummary(t *testing.T) {
	s, ts, fm := newTestServer(t)
	ctx := context.Background()
	_ = s.store.PutSetting(ctx, setSMTP, SMTPSettings{Host: "localhost", From: "inv@example.com", Port: 25})
	as := s.alertSettings(ctx)
	as.Recipients = []string{"admin@example.com"}
	_ = s.store.PutSetting(ctx, setAlerts, as)
	var mu sync.Mutex
	var bodies []string
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.URL.Path+" "+string(b))
		mu.Unlock()
	}))
	defer recv.Close()

	// Nothing open: no summary.
	s.sendSummaries(ctx, s.alertSettings(ctx), time.Now())
	if len(fm.sent) != 0 {
		t.Fatalf("summary without anything open: %v", fm.sent)
	}

	toks, _ := s.store.ListTokens(ctx)
	other, _ := s.store.CreateArea(ctx, "Workshop", "")
	_ = s.store.SetAreaRecipients(ctx, other.ID, []string{"workshop@example.com"})
	tokB, _ := s.store.CreateToken(ctx, randomToken(24), "w", other.ID)
	a := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-ANNA", OS: "windows", Arch: "amd64", HardwareID: "HW-A"})
	b := enroll(t, ts, tokB.Token, protocol.Identity{Hostname: "PC-BRAVO", OS: "windows", Arch: "amd64", HardwareID: "HW-B"})
	for _, cred := range []string{a.Credential, b.Credential} {
		postJSON(t, ts.URL+protocol.APIPrefix+"/report", cred, sampleReport(time.Now()), nil)
	}
	for _, c := range []store.Channel{
		{Name: "weekly", Kind: store.ChannelWebhook, Config: store.ChannelConfig{URL: recv.URL + "/weekly"}, MinSeverity: SevWarning, Enabled: true, Weekly: true},
		{Name: "not weekly", Kind: store.ChannelWebhook, Config: store.ChannelConfig{URL: recv.URL + "/no"}, MinSeverity: SevWarning, Enabled: true},
	} {
		_ = s.store.CreateChannel(ctx, &c)
	}
	// A collector of PC-BRAVO reported a warning.
	tx, _ := s.store.DB.BeginTx(ctx, nil)
	_ = s.store.PutSnapshot(ctx, tx, store.Snapshot{DeviceID: b.DeviceID, Collector: protocol.CollectSMART, CollectedAt: time.Now(), ReceivedAt: time.Now(),
		Warnings: []string{"/dev/sda: json: cannot unmarshal number into media_errors"}})
	_ = tx.Commit()
	s.runAlerts(ctx, nil)
	fm.sent, fm.to, fm.mails = nil, nil, nil
	bodies = nil

	s.sendSummaries(ctx, s.alertSettings(ctx), time.Now())
	if len(fm.mails) != 2 {
		t.Fatalf("expected 2 summary mails, got %v", fm.sent)
	}
	for i, m := range fm.mails {
		switch fm.to[i][0] {
		case "admin@example.com":
			if !strings.Contains(m.Text, "PC-ANNA") || !strings.Contains(m.Text, "PC-BRAVO") {
				t.Errorf("global summary lacks devices: %s", m.Text)
			}
		case "workshop@example.com":
			if strings.Contains(m.Text, "PC-ANNA") || !strings.Contains(m.Text, "PC-BRAVO") || !strings.Contains(m.Subject, "Workshop") {
				t.Errorf("area summary: %s / %s", m.Subject, m.Text)
			}
		default:
			t.Errorf("unexpected recipients %v", fm.to[i])
		}
		if !strings.Contains(m.Text, "Weekly summary") || !strings.Contains(m.Text, "Turn it off") {
			t.Errorf("summary text: %s", m.Text)
		}
		if !strings.Contains(m.Text, "Data collection problems · 1\n  - PC-BRAVO: smart: /dev/sda: json: cannot unmarshal number into media_errors\n") || strings.Contains(m.Text, "PC-ANNA: smart") {
			t.Errorf("collection problems in the summary: %s", m.Text)
		}
	}
	if len(bodies) != 1 || !strings.HasPrefix(bodies[0], "/weekly ") {
		t.Fatalf("channel summaries: %v", bodies)
	}
	var msg summaryChannelMessage
	if err := json.Unmarshal([]byte(strings.TrimPrefix(bodies[0], "/weekly ")), &msg); err != nil || msg.Event != "weekly_summary" || len(msg.Devices) != 2 || len(msg.Problems) != 1 {
		t.Errorf("channel summary: %s", bodies[0])
	}
}

// TestAgentUpdateFailedRetry: the alert stays open while the update is
// offered again and closes once it worked.
func TestAgentUpdateFailedRetry(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, sampleReport(time.Now()), nil)
	state := func(st string) *store.Alert {
		t.Helper()
		_ = s.store.SetUpdateState(ctx, er.DeviceID, "9.9.9", st, map[string]string{updFailed: "connection reset"}[st])
		s.runAlerts(ctx, nil)
		open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
		for _, a := range open {
			if a.Rule == "agent_update_failed" {
				return &a
			}
		}
		return nil
	}
	if a := state(updFailed); a == nil || !strings.Contains(a.Message, "connection reset") {
		t.Fatalf("failed update: %+v", a)
	}
	for range 2 {
		if a := state(updOffered); a == nil || !strings.HasSuffix(a.Message, "connection reset – retrying.") {
			t.Fatalf("retry closed the alert or repeated the note: %+v", a)
		}
	}
	if a := state(updDone); a != nil {
		t.Errorf("alert still open after the update worked: %+v", a)
	}
	// A fresh offer without a previous failure opens nothing.
	if a := state(updOffered); a != nil {
		t.Errorf("alert for a normal offer: %+v", a)
	}
}

func TestCollectionProblemsUI(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-ANNA", OS: "windows", Arch: "amd64", HardwareID: "HW-A"})
	postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, sampleReport(time.Now()), nil)
	admin, _ := s.store.UserByName(ctx, "admin")
	_ = s.store.SetPassword(ctx, admin.ID, admin.PasswordHash, false)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	if _, p := adm.get("/"); strings.Contains(p, "data collection problem") {
		t.Error("problem shown without warnings")
	}
	tx, _ := s.store.DB.BeginTx(ctx, nil)
	_ = s.store.PutSnapshot(ctx, tx, store.Snapshot{DeviceID: er.DeviceID, Collector: protocol.CollectSMART, CollectedAt: time.Now(), ReceivedAt: time.Now(),
		Warnings: []string{"/dev/sda: something odd", "second"}})
	_ = s.store.PutSnapshot(ctx, tx, store.Snapshot{DeviceID: er.DeviceID, Collector: protocol.CollectUpdates, CollectedAt: time.Now(), ReceivedAt: time.Now(), Error: "update search failed"})
	_ = tx.Commit()
	for _, path := range []string{"/", "/?view=security"} {
		if _, p := adm.get(path); !strings.Contains(p, "?tab=agent#problems\">⚠ 3 data collection problems</a>") {
			t.Errorf("%s: device list lacks the problem marker", path)
		}
	}
	_, p := adm.get("/devices/" + er.DeviceID + "?tab=agent")
	for _, want := range []string{`<h2>Data collection problems</h2>`, "/dev/sda: something odd", "update search failed", "github.com/Commifreak/inventory/issues", `href="#problems">2 warning(s)</a>`} {
		if !strings.Contains(p, want) {
			t.Errorf("agent tab lacks %q", want)
		}
	}
	if !strings.Contains(p, `Agent <span class="dot st-bg-warning">`) {
		t.Error("agent tab has no marker in the tab bar")
	}
}

func TestSummaryLists(t *testing.T) {
	const latest = "1.4.7-edge.202612271203"
	day := func(d int) time.Time { return time.Date(2026, 12, d, 12, 0, 0, 0, time.Local) }
	sm := summary{
		Outdated: []outdatedAgent{
			{"PC-ANNA", "1.1.1-edge.202612131218", latest, day(14)},
			{"PC-BRAVO", "1.4.5", latest, day(15)},
			{"PC-CLARA", "1.4.7-edge.202612261203", latest, day(26)},
			{"PC-DORA", "1.4.7-edge.202612271100", latest, day(27)},
		},
		New:      []newDevice{{"PC-<EMIL>", day(22)}},
		Problems: []deviceProblem{{"PC-ANNA", "smart: something odd"}},
	}
	got := sm.lists("https://inventory.example.com/")
	built, _ := time.Parse("200601021504", "202612271100")
	want := []mailListItem{{Name: "PC-ANNA", Info: "1.1.1-edge · seen 2026-12-14"}, {Name: "PC-BRAVO", Info: "1.4.5 · seen 2026-12-15"},
		{Name: "PC-CLARA", Info: "1.4.7-edge of 2026-12-26 · seen 2026-12-26"}, {Name: "PC-DORA", Info: "1.4.7-edge of " + fmtTime(built) + " · seen 2026-12-27"}}
	if len(got) != 3 || got[0].Title != "Agents not up to date · 4" || got[0].Lead != "Latest: 1.4.7-edge of 2026-12-27" || !slices.Equal(got[0].Items, want) || got[0].More != 0 {
		t.Errorf("lists: %+v", got)
	}
	tg := summaryTelegramText(summaryChannelMessage{Instance: "Test"}, sm)
	for _, w := range []string{"0 open alerts on 0 devices", "<b>Agents not up to date · 4</b>\nLatest: 1.4.7-edge of 2026-12-27\n• PC-ANNA – 1.1.1-edge · seen 2026-12-14", "• PC-&lt;EMIL&gt; – enrolled 2026-12-22", "• PC-ANNA – smart: something odd"} {
		if !strings.Contains(tg, w) {
			t.Errorf("Telegram lacks %q:\n%s", w, tg)
		}
	}

	// Long lists end with a link; Telegram messages stay below the limit.
	for len(sm.Outdated) < 14 {
		sm.Outdated = append(sm.Outdated, sm.Outdated[0])
	}
	sm.Problems = slices.Repeat([]deviceProblem{{strings.Repeat("n", 100), strings.Repeat("<", 400)}}, 30)
	if l := sm.lists("https://inventory.example.com/")[0]; len(l.Items) != mailListItems || l.More != 4 || l.MoreURL == "" {
		t.Errorf("long list: %+v", l)
	}
	msg := summaryChannelMessage{}
	for range 100 {
		msg.Devices = append(msg.Devices, summaryChannelDevice{channelDevice: channelDevice{Name: "PC"}, Alerts: []channelAlert{{Title: "Updates pending"}}})
	}
	if tg = summaryTelegramText(msg, sm); len(tg) > 4096 || !strings.Contains(tg, "Agents not up to date · 14") || !strings.Contains(tg, "+4 more") {
		t.Errorf("long Telegram text (%d bytes):\n%s", len(tg), tg)
	}
}
