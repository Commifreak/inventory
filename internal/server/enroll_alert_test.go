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

	// Off by default: event, no alert.
	pc := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-1", OS: "windows", Arch: "amd64", HardwareID: "HW1"})
	s.runAlerts(ctx, nil)
	if n, _ := s.store.CountEvents(ctx, pc.DeviceID, protocol.EventDeviceEnrolled, time.Time{}, true); n != 1 {
		t.Fatalf("enrollment events: %d", n)
	}
	if m := alert(pc.DeviceID); m != "" {
		t.Fatalf("alert although the rule is off: %s", m)
	}

	as = s.alertSettings(ctx)
	as.Rules["device_enrolled"] = RuleConfig{Enabled: true, Severity: SevWarning, Params: map[string]float64{"hours": 24}}
	_ = s.store.PutSetting(ctx, setAlerts, as)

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
