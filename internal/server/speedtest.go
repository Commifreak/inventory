package server

import (
	"net/http"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// speedTestPause is the least time between two speed tests of a device.
const speedTestPause = 10 * time.Minute

// speedTestView is the speed test part of the network card.
type speedTestView struct {
	Tests []speedTestRow
	// Busy: a test is waiting or running, Paused: the last one is too recent.
	Busy, Paused bool
}

type speedTestRow struct {
	store.SpeedTest
	State string // waiting, running, done, failed, expired, lost
}

func newSpeedTestView(tests []store.SpeedTest, now time.Time) speedTestView {
	var v speedTestView
	for i, t := range tests {
		row := speedTestRow{SpeedTest: t}
		switch {
		case t.Waiting(now):
			row.State = "waiting"
		case t.StartedAt.IsZero():
			row.State = "expired"
		case t.Running(now):
			row.State = "running"
		case t.FinishedAt.IsZero():
			row.State = "lost"
		case t.Error != "":
			row.State = "failed"
		default:
			row.State = "done"
		}
		if i == 0 {
			v.Busy = row.State == "waiting" || row.State == "running"
			v.Paused = !v.Busy && !t.StartedAt.IsZero() && now.Sub(t.StartedAt) < speedTestPause
		}
		v.Tests = append(v.Tests, row)
	}
	return v
}

// handleDeviceSpeedTest asks the agent for one internet speed test. Besides
// the policies this is the only thing the server makes a client do; the
// agent decides where and how much to measure.
func (w *webUI) handleDeviceSpeedTest(rw http.ResponseWriter, r *http.Request) {
	d := w.loadDevice(rw, r)
	if d == nil {
		return
	}
	back := "/devices/" + d.ID + "?tab=overview"
	now := time.Now()
	tests, err := w.s.store.SpeedTests(r.Context(), d.ID)
	if err != nil {
		redirectError(rw, r, back, "The speed test could not be requested.")
		return
	}
	switch v := newSpeedTestView(tests, now); {
	case !d.RevokedAt.IsZero():
		redirectError(rw, r, back, "This device is revoked.")
		return
	case v.Busy:
		redirectError(rw, r, back, "A speed test is already requested.")
		return
	case v.Paused:
		redirectError(rw, r, back, "The last speed test was only a few minutes ago. Please wait 10 minutes between two tests.")
		return
	}
	if err := w.s.store.RequestSpeedTest(r.Context(), d.ID, now); err != nil {
		redirectError(rw, r, back, "The speed test could not be requested.")
		return
	}
	w.s.auditArea(r, d.AreaID, "device.speedtest", d.ID+" "+d.Hostname)
	redirectFlash(rw, r, back, "Speed test requested. It runs at the next check-in.")
}

// handleSpeedTestResult stores the result of a test the server asked for.
func (s *Server) handleSpeedTestResult(w http.ResponseWriter, r *http.Request) {
	d := deviceFrom(r.Context())
	if !d.RevokedAt.IsZero() {
		jsonError(w, http.StatusGone, "device revoked")
		return
	}
	var res protocol.SpeedTestResult
	if err := readJSON(r, 64<<10, &res); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid speed test: "+err.Error())
		return
	}
	res.Adapter, res.Error = truncate(res.Adapter, 100), truncate(res.Error, 300)
	res.DownMbps, res.UpMbps, res.PingMs, res.LinkMbps = max(res.DownMbps, 0), max(res.UpMbps, 0), max(res.PingMs, 0), max(res.LinkMbps, 0)
	if err := s.store.FinishSpeedTest(r.Context(), d.ID, res, time.Now()); err != nil {
		jsonError(w, http.StatusConflict, "no speed test was requested")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
