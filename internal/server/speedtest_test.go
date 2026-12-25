package server

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestSpeedTestRequest(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := t.Context()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, sampleReport(time.Now()), nil)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	adm.post("/account/password", url.Values{"current": {"initial-password-1"}, "new": {"changed-password-1"}, "confirm": {"changed-password-1"}})
	page := "/devices/" + er.DeviceID
	contains := func(step string, want ...string) {
		t.Helper()
		_, p := adm.get(page)
		for _, w := range want {
			if !strings.Contains(p, w) {
				t.Errorf("%s: %q missing", step, w)
			}
		}
	}
	version := "0.1.0" // the bundled one: no update offered
	checkin := func(features ...string) bool {
		t.Helper()
		var resp protocol.CheckinResponse
		if code := postJSON(t, ts.URL+protocol.APIPrefix+"/checkin", er.Credential, protocol.CheckinRequest{AgentVersion: version, Features: features}, &resp); code != 200 {
			t.Fatalf("checkin: %d", code)
		}
		return resp.SpeedTest
	}
	result := func(r protocol.SpeedTestResult) int {
		return postJSON(t, ts.URL+protocol.APIPrefix+"/speedtest", er.Credential, r, nil)
	}

	contains("no test yet", "<button>Run speed test</button>")
	if checkin(protocol.FeatureSpeedTest) || result(protocol.SpeedTestResult{DownMbps: 1}) != 409 {
		t.Fatal("speed test without a request")
	}
	adm.post(page+"/speedtest", nil)
	contains("requested", "runs at the next check-in</span>", "<button disabled>Run speed test</button>")
	adm.post(page+"/speedtest", nil)
	if l, _ := s.store.SpeedTests(ctx, er.DeviceID); len(l) != 1 {
		t.Fatalf("requested twice: %d", len(l))
	}
	if checkin() { // older agent: the request waits for its update
		t.Fatal("request sent to an agent that does not know it")
	}
	version = "0.0.9"
	if checkin(protocol.FeatureSpeedTest) {
		t.Fatal("request sent together with an update")
	}
	version = "0.1.0"
	if !checkin(protocol.FeatureSpeedTest) || checkin(protocol.FeatureSpeedTest) {
		t.Fatal("request not delivered exactly once")
	}
	contains("running", ">running</span>", "<button disabled>")
	if code := result(protocol.SpeedTestResult{DownMbps: 93.6, UpMbps: 4.25, PingMs: 13.7, Adapter: "WLAN", Wireless: true, LinkMbps: 867}); code != 200 {
		t.Fatalf("result: %d", code)
	}
	contains("done", ">94 Mbps<", ">4.3 Mbps<", ">14 ms<", `WLAN 📶 <span class="sub">867 Mbps</span>`, "<button disabled>", "available again 10 minutes")
	if result(protocol.SpeedTestResult{DownMbps: 1}) != 409 {
		t.Error("second result accepted")
	}
	var audited int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='device.speedtest' AND username='admin'`).Scan(&audited)
	if audited != 1 {
		t.Errorf("%d audit entries, want 1", audited)
	}

	// 10 minutes later: a failed test; a device that goes off leaves no result.
	age := func() {
		_, _ = s.store.DB.Exec(`UPDATE speed_tests SET requested_at=requested_at-700, started_at=started_at-700, finished_at=finished_at-700`)
	}
	age()
	adm.post(page+"/speedtest", nil)
	checkin(protocol.FeatureSpeedTest)
	result(protocol.SpeedTestResult{Error: "download: speed.cloudflare.com answered 429 Too Many Requests"})
	contains("failed", ">failed</span>", "answered 429")
	age()
	adm.post(page+"/speedtest", nil)
	checkin(protocol.FeatureSpeedTest)
	age()
	contains("lost", ">no result</span>", "<button>Run speed test</button>")
	// A request nobody picked up is dropped after 7 days.
	adm.post(page+"/speedtest", nil)
	_, _ = s.store.DB.Exec(`UPDATE speed_tests SET requested_at=requested_at-8*86400`)
	contains("expired", ">not run</span>", "<button>Run speed test</button>")
	if checkin(protocol.FeatureSpeedTest) {
		t.Error("expired request delivered")
	}
	for range 12 {
		_ = s.store.RequestSpeedTest(ctx, er.DeviceID, 0, time.Now())
	}
	if l, _ := s.store.SpeedTests(ctx, er.DeviceID); len(l) != 10 {
		t.Errorf("%d tests kept, want 10", len(l))
	}
}

// Whoever asked for the test gets a mail when the result comes late.
func TestSpeedTestLateMail(t *testing.T) {
	s, ts, fm := newTestServer(t)
	ctx := t.Context()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, sampleReport(time.Now()), nil)
	admin, _ := s.store.UserByName(ctx, "admin")
	_ = s.store.SetPassword(ctx, admin.ID, admin.PasswordHash, false)
	other, _ := s.store.CreateArea(ctx, "Other", "")
	addUser(t, s, "bob", false, toks[0].AreaID)
	addUser(t, s, "eve", false, other.ID)
	for _, n := range []string{"bob", "eve"} {
		u, _ := s.store.UserByName(ctx, n)
		_ = s.store.UpdateUserOIDC(ctx, u.ID, "sub-"+n, n+"@example.com")
	}
	run := func(user string, age time.Duration, res protocol.SpeedTestResult) []string {
		t.Helper()
		fm.sent, fm.to, fm.mails = nil, nil, nil
		u, _ := s.store.UserByName(ctx, user)
		if err := s.store.RequestSpeedTest(ctx, er.DeviceID, u.ID, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
		_, _ = s.store.StartSpeedTest(ctx, er.DeviceID, time.Now())
		if code := postJSON(t, ts.URL+protocol.APIPrefix+"/speedtest", er.Credential, res, nil); code != 200 {
			t.Fatalf("result: %d", code)
		}
		s.wg.Wait()
		return fm.sent
	}
	ok := protocol.SpeedTestResult{DownMbps: 251.7, UpMbps: 42.6, PingMs: 9.1, Adapter: "Ethernet", LinkMbps: 1000}
	if m := run("bob", 2*time.Hour, ok); len(m) != 0 {
		t.Errorf("mail without SMTP: %v", m)
	}
	_ = s.store.PutSetting(ctx, setSMTP, SMTPSettings{Host: "localhost", From: "inv@example.com", Port: 25})
	if m := run("bob", 10*time.Minute, ok); len(m) != 0 {
		t.Errorf("mail for a result in time: %v", m)
	}
	if m := run("admin", 2*time.Hour, ok); len(m) != 0 {
		t.Errorf("mail for a user without address: %v", m)
	}
	if m := run("eve", 2*time.Hour, ok); len(m) != 0 {
		t.Errorf("mail to a user who does not see the device: %v", m)
	}
	m := run("bob", 2*time.Hour, ok)
	if len(m) != 1 || !strings.HasSuffix(m[0], "Speed test finished: PC") || strings.Join(fm.to[0], ",") != "bob@example.com" {
		t.Fatalf("late result: %v to %v", m, fm.to)
	}
	for _, w := range []string{"Download: 252 Mbps", "Upload: 43 Mbps", "Ping: 9 ms", "Connection: Ethernet, 1 Gbps"} {
		if !strings.Contains(fm.mails[0].Text, w) {
			t.Errorf("%q missing in %s", w, fm.mails[0].Text)
		}
	}
	if m := run("bob", 2*time.Hour, protocol.SpeedTestResult{Error: "latency: timeout"}); len(m) != 1 || !strings.HasSuffix(m[0], "Speed test failed: PC") ||
		!strings.Contains(fm.mails[0].Text, "Reason: latency: timeout") {
		t.Errorf("late failure: %v", m)
	}

	// The hint next to the button; the user is stored with the request.
	_, _ = s.store.DB.Exec(`DELETE FROM speed_tests`)
	const hint = "You get a mail if it takes longer"
	bob, _ := login(t, ts, "bob", "area-password-123")
	adm, _ := login(t, ts, "admin", "initial-password-1")
	page := "/devices/" + er.DeviceID
	if _, p := bob.get(page); !strings.Contains(p, hint) {
		t.Error("hint missing")
	}
	bob.post(page+"/speedtest", nil)
	if _, p := bob.get(page); !strings.Contains(p, hint) {
		t.Error("hint missing while waiting")
	}
	if _, p := adm.get(page); strings.Contains(p, hint) {
		t.Error("hint for a user without address")
	}
	u, _ := s.store.UserByName(ctx, "bob")
	if l, _ := s.store.SpeedTests(ctx, er.DeviceID); len(l) != 1 || l[0].RequestedBy != u.ID {
		t.Errorf("requester not stored: %+v", l)
	}
}
