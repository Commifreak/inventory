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
