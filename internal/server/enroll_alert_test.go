package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestDeviceEnrolledAlert(t *testing.T) {
	s, ts, fm := newTestServer(t)
	ctx := context.Background()
	_ = s.store.PutSetting(ctx, setSMTP, SMTPSettings{Host: "localhost", From: "inv@example.com", Port: 25})
	as := s.alertSettings(ctx)
	as.Recipients = []string{"admin@example.com"}
	_ = s.store.PutSetting(ctx, setAlerts, as)
	toks, _ := s.store.ListTokens(ctx)
	alert := func(id string) string {
		open, _ := s.store.OpenAlertsForDevice(ctx, id)
		for _, a := range open {
			if a.Rule == "device_enrolled" {
				return a.Message
			}
		}
		return ""
	}

	// On by default: event and alert.
	pc := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-1", OS: "windows", Arch: "amd64", HardwareID: "HW1"})
	s.runAlerts(ctx, nil)
	if n, _ := s.store.CountEvents(ctx, pc.DeviceID, protocol.EventDeviceEnrolled, time.Time{}, true); n != 1 {
		t.Fatalf("enrollment events: %d", n)
	}
	if m := alert(pc.DeviceID); !strings.Contains(m, "New device enrolled: PC-1") || strings.Contains(m, "signed in") {
		t.Fatalf("no alert by default (or a user note without user data): %q", m)
	}

	// The signed-in users the agent sends with the enrollment.
	api := ts.URL + protocol.APIPrefix
	var withUser, nobody protocol.EnrollResponse
	postJSON(t, api+"/enroll", "", protocol.EnrollRequest{Token: toks[0].Token, AgentVersion: "0.0.9", SignedIn: []string{`PC-3\anna (Console, active)`},
		Identity: protocol.Identity{Hostname: "PC-3", OS: "windows", Arch: "amd64", HardwareID: "HW3"}}, &withUser)
	postJSON(t, api+"/enroll", "", protocol.EnrollRequest{Token: toks[0].Token, AgentVersion: "0.0.9", SignedIn: []string{},
		Identity: protocol.Identity{Hostname: "PC-4", OS: "windows", Arch: "amd64", HardwareID: "HW4"}}, &nobody)
	s.runAlerts(ctx, nil)
	if m := alert(withUser.DeviceID); !strings.Contains(m, `from 127.0.0.1 – signed in: PC-3\anna (Console, active)`) {
		t.Errorf("signed-in user missing: %q", m)
	}
	if m := alert(nobody.DeviceID); !strings.Contains(m, "– no user signed in") {
		t.Errorf("no-user note missing: %q", m)
	}

	// A new device: alert and mail.
	nb := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "NOTEBOOK", OS: "linux", Arch: "arm64", HardwareID: "HW2"})
	s.runAlerts(ctx, nil)
	if m := alert(nb.DeviceID); !strings.Contains(m, "New device enrolled: NOTEBOOK (linux/arm64, agent 0.0.9) with token") {
		t.Fatalf("no alert for a new device: %q", m)
	}
	sent := false
	for _, m := range fm.mails {
		if strings.Contains(m.Subject, "NOTEBOOK") && strings.Contains(m.Text+m.HTML, "New device enrolled") {
			sent = true
		}
	}
	if !sent {
		t.Errorf("no mail for the new device: %+v", fm.mails)
	}

	// The same hardware again: re-enrolled.
	enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "NOTEBOOK", OS: "linux", Arch: "arm64", HardwareID: "HW2"})
	s.runAlerts(ctx, nil)
	if m := alert(nb.DeviceID); !strings.Contains(m, "2 enrollment(s)") || !strings.Contains(m, "re-enrolled") {
		t.Fatalf("re-enrollment: %q", m)
	}
}
