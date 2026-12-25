package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// speedTestPause is the least time between two speed tests of a device.
const speedTestPause = 10 * time.Minute

// speedTestLate: results that arrive later than this after the request (the
// device was off) are mailed to the user who asked for the test.
const speedTestLate = 30 * time.Minute

// speedTestView is the speed test part of the network card.
type speedTestView struct {
	Tests []speedTestRow
	// Busy: a test is waiting or running, Paused: the last one is too recent.
	Busy, Paused bool
	// MailHint: the user gets a mail if the result comes late.
	MailHint bool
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

// speedTestUser is who gets the mail about a late result: in a support
// session the superadmin, not the user they are signed in as.
func speedTestUser(ctx context.Context) *store.User {
	if imp := impersonatorFrom(ctx); imp != nil {
		return imp
	}
	return userFrom(ctx)
}

// speedTestView returns the speed test part of a device page.
func (s *Server) speedTestView(ctx context.Context, d *store.Device, now time.Time) speedTestView {
	tests, _ := s.store.SpeedTests(ctx, d.ID)
	v := newSpeedTestView(tests, now)
	u := speedTestUser(ctx)
	v.MailHint = !v.Paused && u != nil && u.Email != "" && s.smtpSettings(ctx).Configured() &&
		(!v.Busy || tests[0].RequestedBy == u.ID)
	return v
}

// mailLateSpeedTest tells the user who asked for a test that it ran after all.
func (s *Server) mailLateSpeedTest(ctx context.Context, d *store.Device, t *store.SpeedTest) {
	if t.RequestedBy == 0 || t.FinishedAt.Sub(t.RequestedAt) <= speedTestLate || !s.smtpSettings(ctx).Configured() {
		return
	}
	u, err := s.store.UserByID(ctx, t.RequestedBy)
	if err != nil || u.Email == "" || u.Disabled {
		return
	}
	// The user or the device may have changed areas since.
	if acc, err := s.loadAccess(ctx, u); err != nil || !acc.sees(d.AreaID) {
		return
	}
	if err := s.mailer.Send(ctx, []string{u.Email}, s.speedTestMail(ctx, d, t)); err != nil {
		s.log.Warn("sending speed test mail failed", "device", d.ID, "err", err)
	}
}

func (s *Server) speedTestMail(ctx context.Context, d *store.Device, t *store.SpeedTest) Mail {
	md := mailData{Instance: s.generalSettings(ctx).InstanceName, Heading: "Speed test finished", Severity: "resolved", Device: d.Name(),
		Footer: "Sent by Inventory because you requested this speed test and the result took longer than 30 minutes."}
	md.Rows = [][2]string{{"Requested", fmtTime(t.RequestedAt)}, {"Finished", fmtTime(t.FinishedAt)}}
	if t.Error != "" {
		md.Heading, md.Severity = "Speed test failed", SevWarning
		md.Rows = append(md.Rows, [2]string{"Reason", t.Error})
	} else {
		md.Rows = append(md.Rows, [2]string{"Download", formatSpeed(t.DownMbps)}, [2]string{"Upload", formatSpeed(t.UpMbps)},
			[2]string{"Ping", fmt.Sprintf("%.0f ms", t.PingMs)})
		conn := t.Adapter
		if t.LinkMbps > 0 {
			conn = strings.TrimPrefix(conn+", "+formatMbps(t.LinkMbps), ", ")
		}
		if conn != "" {
			md.Rows = append(md.Rows, [2]string{"Connection", conn})
		}
	}
	if s.cfg.BaseURL != "" {
		md.URL = s.cfg.BaseURL + "/devices/" + d.ID
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n\n", md.Heading, md.Device)
	for _, r := range md.Rows {
		fmt.Fprintf(&b, "%s: %s\n", r[0], r[1])
	}
	if md.URL != "" {
		fmt.Fprintf(&b, "\n%s\n", md.URL)
	}
	fmt.Fprintf(&b, "\n%s\n", md.Footer)
	return Mail{Subject: fmt.Sprintf("[%s] %s: %s", md.Instance, md.Heading, d.Name()), Text: b.String(), HTML: renderMailHTML(md)}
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
	if err := w.s.store.RequestSpeedTest(r.Context(), d.ID, speedTestUser(r.Context()).ID, now); err != nil {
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
	t, err := s.store.FinishSpeedTest(r.Context(), d.ID, res, time.Now())
	if err != nil {
		jsonError(w, http.StatusConflict, "no speed test was requested")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	// The agent does not wait for the mail server.
	ctx := context.WithoutCancel(r.Context())
	s.wg.Go(func() { s.mailLateSpeedTest(ctx, d, t) })
}
