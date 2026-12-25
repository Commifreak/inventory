package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// speedServer behaves like speed.cloudflare.com; delay slows each
// response down.
func speedServer(t *testing.T, delay time.Duration, down, up *atomic.Int64) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__down", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("User-Agent") != "inventory-agent" {
			t.Errorf("headers sent to the test server: %v", r.Header)
		}
		n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		w.Header().Add("Server-Timing", "cfSpeedEdge;dur=1, cfSpeedWorker;dur=2")
		w.Header().Add("Server-Timing", `cfL4;desc="?proto=TCP&rtt=9065&min_rtt=9063"`)
		if n == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		buf := make([]byte, 16<<10)
		for n > 0 {
			k, err := w.Write(buf[:min(n, len(buf))])
			if err != nil {
				return
			}
			down.Add(int64(k))
			n -= k
			time.Sleep(delay)
		}
	})
	mux.HandleFunc("POST /__up", func(_ http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		up.Add(n)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func testTester(url string) *speedTester {
	t := newSpeedTester()
	t.url, t.duration, t.warmup, t.maxBytes, t.chunk = url, 400*time.Millisecond, 100*time.Millisecond, 1<<40, 1<<20
	t.http.Transport.(*http.Transport).Proxy = nil
	return t
}

func TestSpeedTest(t *testing.T) {
	var down, up atomic.Int64
	ts := speedServer(t, time.Millisecond, &down, &up)
	start := time.Now()
	r := testTester(ts.URL).run(t.Context())
	if r.Error != "" || r.DownMbps <= 0 || r.UpMbps <= 0 || r.PingMs < 5 || r.Adapter == "" {
		t.Fatalf("result: %+v", r)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

// The amount of data is limited even on fast connections.
func TestSpeedTestDataLimit(t *testing.T) {
	var down, up atomic.Int64
	ts := speedServer(t, 0, &down, &up)
	st := testTester(ts.URL)
	st.duration, st.maxBytes, st.chunk = 20*time.Second, 8<<20, 4<<20
	start := time.Now()
	if r := st.run(t.Context()); r.Error != "" || r.DownMbps <= 0 || r.UpMbps <= 0 {
		t.Fatalf("result: %+v", r)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("not stopped by the data limit: %s", d)
	}
	// Buffers of the connections may hold some more.
	if n := down.Load(); n > 40<<20 {
		t.Errorf("downloaded %d bytes", n)
	}
	if speedTestMaxBytes > 500_000_000 || speedTestDuration > 10*time.Second || !strings.HasPrefix(speedTestURL, "https://") {
		t.Error("limits changed: update the docs and the tip on the device page")
	}
}

func TestSpeedTestErrors(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "slow down", http.StatusTooManyRequests) }))
	defer ts.Close()
	if r := testTester(ts.URL).run(t.Context()); !strings.Contains(r.Error, "429 Too Many Requests") {
		t.Errorf("rejected: %+v", r)
	}
	var down, up atomic.Int64
	ok := speedServer(t, time.Millisecond, &down, &up)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if r := testTester(ok.URL).run(ctx); r.Error == "" {
		t.Errorf("stopped test reported as complete: %+v", r)
	}
}

func TestServerTime(t *testing.T) {
	for want, lines := range map[float64][]string{
		33:   {"cfSpeedEdge;dur=3, cfSpeedWorker;dur=30", `cfL4;desc="?proto=TCP&rtt=9065&min_rtt=9063"`},
		12.5: {"cfRequestDuration;dur=12.5"},
		0:    {`cfL4;desc="?proto=TCP&rtt=9065"`},
	} {
		if got := serverTime(http.Header{"Server-Timing": lines}); got != want {
			t.Errorf("%v: %v, want %v", lines, got, want)
		}
	}
}
