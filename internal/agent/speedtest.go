package agent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// The internet speed test runs only when somebody asks for it on the server.
// The server just says "measure": the address and all limits are fixed here.
const (
	speedTestURL       = "https://speed.cloudflare.com"
	speedTestDuration  = 10 * time.Second // per direction
	speedTestMaxBytes  = 500_000_000      // per direction
	speedTestWarmup    = 2 * time.Second  // ignored: connections speed up first
	speedTestParallel  = 4                // connections, like browsers' speed tests
	speedTestChunk     = 25_000_000       // bytes per request
	speedTestPings     = 10
	speedTestMinPause  = 9 * time.Minute // between two tests; the server asks for 10
	speedTestPingLimit = 10 * time.Second
)

// speedTester holds the limits, so that tests can shrink them.
type speedTester struct {
	url              string
	duration, warmup time.Duration
	maxBytes         int64
	chunk            int64
	http             *http.Client
}

func newSpeedTester() *speedTester {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = systemProxy
	tr.DisableCompression = true
	// HTTP/1.1: one TCP connection per parallel request.
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	tr.MaxIdleConnsPerHost = speedTestParallel
	return &speedTester{url: speedTestURL, duration: speedTestDuration, warmup: speedTestWarmup, maxBytes: speedTestMaxBytes, chunk: speedTestChunk,
		http: &http.Client{Transport: tr}}
}

// SpeedTest measures latency, download and upload against Cloudflare.
func SpeedTest(ctx context.Context) protocol.SpeedTestResult {
	return newSpeedTester().run(ctx)
}

func (t *speedTester) run(ctx context.Context) protocol.SpeedTestResult {
	defer t.http.CloseIdleConnections()
	var r protocol.SpeedTestResult
	ping, local, err := t.ping(ctx)
	if err != nil {
		r.Error = "latency: " + err.Error()
		return r
	}
	r.PingMs = round1(ping)
	r.Adapter, r.Wireless, r.LinkMbps = adapterOf(ctx, local)
	down, err := t.transfer(ctx, false)
	if err != nil {
		r.Error = "download: " + err.Error()
		return r
	}
	r.DownMbps = round1(down)
	up, err := t.transfer(ctx, true)
	if err != nil {
		r.Error = "upload: " + err.Error()
		return r
	}
	r.UpMbps = round1(up)
	return r
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// Cloudflare's processing time: "cfSpeedEdge;dur=3, cfSpeedWorker;dur=30",
// formerly "cfRequestDuration;dur=12.5".
var serverDuration = regexp.MustCompile(`\bcf(?:Speed\w*|RequestDuration);\s*dur=([\d.]+)`)

// serverTime returns the processing time in ms from the Server-Timing headers.
func serverTime(h http.Header) (ms float64) {
	for _, m := range serverDuration.FindAllStringSubmatch(strings.Join(h.Values("Server-Timing"), ", "), -1) {
		f, _ := strconv.ParseFloat(m[1], 64)
		ms += f
	}
	return ms
}

// ping returns the median time to the first byte of empty responses without
// the server's own processing time, and the local address that was used.
func (t *speedTester) ping(ctx context.Context) (ms float64, local net.IP, err error) {
	ctx, cancel := context.WithTimeout(ctx, speedTestPingLimit)
	defer cancel()
	var times []float64
	for i := range speedTestPings + 1 {
		start := time.Now()
		var sent, first atomic.Int64 // set by the transport's goroutines
		trace := &httptrace.ClientTrace{
			GotConn: func(c httptrace.GotConnInfo) {
				if a, ok := c.Conn.LocalAddr().(*net.TCPAddr); ok {
					local = a.IP
				}
			},
			WroteRequest:         func(httptrace.WroteRequestInfo) { sent.Store(int64(time.Since(start))) },
			GotFirstResponseByte: func() { first.Store(int64(time.Since(start))) },
		}
		resp, err := t.request(httptrace.WithClientTrace(ctx, trace), 0, nil, nil)
		if err != nil {
			if len(times) > 0 && ctx.Err() != nil {
				break // slow connection: enough values
			}
			return 0, nil, err
		}
		if i == 0 {
			continue // includes the set-up of the connection
		}
		d := max(float64(first.Load()-sent.Load())/float64(time.Millisecond), 0)
		if s := serverTime(resp); s < d {
			d -= s
		}
		times = append(times, d)
	}
	slices.Sort(times)
	return times[len(times)/2], local, nil
}

// request performs one download (up nil) or upload of n bytes. count is
// called for every part that was received.
func (t *speedTester) request(ctx context.Context, n int64, up io.Reader, count func(int)) (http.Header, error) {
	method, url := http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", t.url, n)
	if up != nil {
		method, url = http.MethodPost, t.url+"/__up"
	}
	req, err := http.NewRequestWithContext(ctx, method, url, up)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "inventory-agent")
	if up != nil {
		req.ContentLength = n
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := resp.Body.Read(buf)
		if count != nil && up == nil {
			count(n)
		}
		if err == io.EOF {
			return resp.Header, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// uploadBody yields n bytes of random data and counts what was sent.
type uploadBody struct {
	data  []byte
	left  int64
	count func(int)
}

func (b *uploadBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(int64(len(p)), b.left)], b.data)
	b.left -= int64(n)
	b.count(n)
	return n, nil
}

// transfer measures one direction in Mbps: several connections at once until
// the time or the amount of data is used up.
func (t *speedTester) transfer(parent context.Context, upload bool) (float64, error) {
	ctx, cancel := context.WithTimeout(parent, t.duration)
	defer cancel()
	var total atomic.Int64
	start := time.Now()
	count := func(n int) {
		if total.Add(int64(n)) >= t.maxBytes {
			cancel()
		}
	}
	// Bytes and time after the warm-up.
	var mu sync.Mutex
	var warmBytes int64
	var warmAt time.Time
	warm := time.AfterFunc(t.warmup, func() {
		mu.Lock()
		defer mu.Unlock()
		warmBytes, warmAt = total.Load(), time.Now()
	})
	defer warm.Stop()

	data := make([]byte, 64<<10)
	_, _ = rand.Read(data)
	errs := make(chan error, speedTestParallel)
	for range speedTestParallel {
		go func() {
			for {
				var body io.Reader
				if upload {
					body = &uploadBody{data: data, left: t.chunk, count: count}
				}
				_, err := t.request(ctx, t.chunk, body, count)
				if ctx.Err() != nil { // time or data used up
					errs <- nil
					return
				}
				if err != nil {
					cancel()
					errs <- err
					return
				}
			}
		}()
	}
	<-ctx.Done()
	end, bytes := time.Now(), total.Load()
	var failed error
	for range speedTestParallel {
		failed = errors.Join(failed, <-errs)
	}
	switch {
	case parent.Err() != nil:
		return 0, parent.Err()
	case failed != nil:
		return 0, failed
	case bytes == 0:
		return 0, errors.New("no data transferred")
	}
	mu.Lock()
	defer mu.Unlock()
	if !warmAt.IsZero() && bytes > warmBytes && end.Sub(warmAt) >= t.warmup/2 {
		start, bytes = warmAt, bytes-warmBytes
	}
	return float64(bytes) * 8 / 1e6 / end.Sub(start).Seconds(), nil
}

// adapterOf describes the network connection with the given local address.
func adapterOf(ctx context.Context, ip net.IP) (name string, wireless bool, linkMbps int) {
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				wireless, linkMbps = interfaceLink(ctx, ifc)
				return ifc.Name, wireless, linkMbps
			}
		}
	}
	return "", false, 0
}

// runSpeedTest is replaced in tests.
var runSpeedTest = SpeedTest

// speedTest runs a test the server asked for and reports the result.
func (a *Agent) speedTest(ctx context.Context) {
	var res protocol.SpeedTestResult
	if since := time.Since(a.state.LastSpeedTest); since >= 0 && since < speedTestMinPause {
		res.Error = "the previous test ran only a few minutes ago"
	} else {
		a.state.LastSpeedTest = time.Now()
		_ = SaveState(a.state)
		a.log.Info("speed test started")
		res = runSpeedTest(ctx)
	}
	if ctx.Err() != nil { // the device shuts down
		return
	}
	a.log.Info("speed test finished", "down", res.DownMbps, "up", res.UpMbps, "ping", res.PingMs, "error", res.Error)
	if err := a.client.SpeedTest(ctx, res); err != nil {
		a.log.Warn("speed test result not delivered", "err", err)
	}
}
