package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// TestSecureBootNoKeys: firmware without Secure Boot keys (setup mode) is
// shown as a hint, not as an error.
func TestSecureBootNoKeys(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	rep := sampleReport(time.Now())
	sec := rep.Sections[protocol.CollectSystem]
	si := sec.Data.(protocol.SystemInfo)
	si.Security.SecureBoot = &protocol.SecureBootInfo{Supported: true, ServicingStatus: "NotStarted", NoKeys: true}
	sec.Data = si
	rep.Sections[protocol.CollectSystem] = sec
	postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil)
	admin, _ := s.store.UserByName(ctx, "admin")
	_ = s.store.SetPassword(ctx, admin.ID, admin.PasswordHash, false)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	_, p := adm.get("/devices/" + er.DeviceID)
	if !strings.Contains(p, "no Secure Boot keys in the firmware") || strings.Contains(p, "reading UEFI db") {
		t.Error("missing keys not shown as a hint")
	}
	s.runAlerts(ctx, nil)
	if open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID); func() bool {
		for _, a := range open {
			if a.Rule == "secureboot_certs" {
				return true
			}
		}
		return false
	}() {
		t.Error("secureboot_certs alert without keys")
	}
}

// TestSecureBootServicing: certificates present but the Windows update not
// finished (boot manager not replaced) is reported; "Updated" is fine.
func TestSecureBootServicing(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		db     *bool
		status string
		want   string // part of the alert message, "" = no alert
	}{
		{&no, "NotStarted", "is missing in the UEFI db"},
		{&yes, "NotStarted", "has not finished the Secure Boot update (servicing status: NotStarted)"},
		{&yes, "InProgress", "waits for a restart"},
		{&yes, "Updated", ""},
		{&yes, "", ""}, // older Windows without the servicing value
	} {
		s, ts, _ := newTestServer(t)
		ctx := context.Background()
		toks, _ := s.store.ListTokens(ctx)
		er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
		rep := sampleReport(time.Now())
		sec := rep.Sections[protocol.CollectSystem]
		si := sec.Data.(protocol.SystemInfo)
		si.Security.SecureBoot = &protocol.SecureBootInfo{Supported: true, Enabled: true, DBHasWindowsUEFICA2023: c.db, ServicingStatus: c.status}
		sec.Data = si
		rep.Sections[protocol.CollectSystem] = sec
		postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil)
		s.runAlerts(ctx, nil)
		open, _ := s.store.OpenAlertsForDevice(ctx, er.DeviceID)
		got := ""
		for _, a := range open {
			if a.Rule == "secureboot_certs" {
				got = a.Message
			}
		}
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("db=%v status=%q: alert %q, want %q", *c.db, c.status, got, c.want)
		}
	}
}
