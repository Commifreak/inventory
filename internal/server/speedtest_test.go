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
		_ = s.store.RequestSpeedTest(ctx, er.DeviceID, time.Now())
	}
	if l, _ := s.store.SpeedTests(ctx, er.DeviceID); len(l) != 10 {
		t.Errorf("%d tests kept, want 10", len(l))
	}
}
