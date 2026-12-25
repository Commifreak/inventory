package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/commifreak/inventory/internal/protocol"
)

// The agent reports the result and refuses a second test right away, whatever
// the server asks for.
func TestAgentSpeedTest(t *testing.T) {
	testRoot = t.TempDir()
	defer func() { testRoot = "" }()
	var got []protocol.SpeedTestResult
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var res protocol.SpeedTestResult
		_ = json.NewDecoder(r.Body).Decode(&res)
		if r.URL.Path == protocol.APIPrefix+"/speedtest" {
			got = append(got, res)
		}
	}))
	defer ts.Close()
	runs := 0
	old := runSpeedTest
	runSpeedTest = func(context.Context) protocol.SpeedTestResult { runs++; return protocol.SpeedTestResult{DownMbps: 50} }
	defer func() { runSpeedTest = old }()
	a := &Agent{state: LoadState(), log: slog.New(slog.DiscardHandler), client: NewClient(ts.URL, "x")}
	a.speedTest(t.Context())
	a.speedTest(t.Context())
	if runs != 1 || len(got) != 2 || got[0].DownMbps != 50 || got[1].Error == "" {
		t.Errorf("runs %d, results %+v", runs, got)
	}
	if LoadState().LastSpeedTest.IsZero() {
		t.Error("time of the last test not kept across restarts")
	}
}
