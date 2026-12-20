package server

import (
	"context"
	"encoding/csv"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// parseCSV reads an export: byte order mark, ";" separated.
func parseCSV(t *testing.T, body string) [][]string {
	t.Helper()
	if !strings.HasPrefix(body, "\ufeff") {
		t.Fatalf("no byte order mark: %q", body[:min(len(body), 40)])
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\ufeff")))
	r.Comma = ';'
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("csv: %v", err)
	}
	return rows
}

func TestCSVExports(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC-ANNA", OS: "windows", Arch: "amd64", HardwareID: "HW-A"})
	postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, sampleReport(time.Now()), nil)
	s.runAlerts(ctx, nil)
	admin, _ := s.store.UserByName(ctx, "admin")
	_ = s.store.SetPassword(ctx, admin.ID, admin.PasswordHash, false)
	adm, _ := login(t, ts, "admin", "initial-password-1")
	// A display name that a spreadsheet would run as a formula.
	adm.post("/devices/"+er.DeviceID+"/settings", url.Values{"display_name": {"=HYPERLINK(1)"}})

	_, body := adm.get("/devices/devices.csv")
	rows := parseCSV(t, body)
	if len(rows) != 2 || len(rows[0]) != len(deviceCSVHeader) {
		t.Fatalf("device CSV: %v", rows)
	}
	col := map[string]string{}
	for i, h := range rows[0] {
		col[h] = rows[1][i]
	}
	for k, want := range map[string]string{"Hostname": "PC-ANNA", "Area": "Default", "System disk": "Samsung SSD 870", "Displays": "DELL U2723QE (7XK2Q93); unknown display",
		"Graphics": "AMD Radeon RX 9070 GRE", "Memory slots used": "1/2", "Smart App Control": "evaluation"} {
		if !strings.Contains(col[k], want) {
			t.Errorf("%s: %q, want %q", k, col[k], want)
		}
	}
	if n := col["Open alerts"]; n == "" || n == "0" {
		t.Errorf("open alerts: %q", n)
	}
	if name := col["Name"]; name != "'=HYPERLINK(1)" {
		t.Errorf("formula not neutralised: %q", name)
	}
	if audit, _ := s.store.ListAudit(ctx, 10, true, nil); !strings.Contains(audit[0].Details, "CSV of 1 device") {
		t.Errorf("export not audited: %+v", audit[0])
	}

	_, body = adm.get("/software.csv?q=office")
	rows = parseCSV(t, body)
	if len(rows) != 2 || rows[1][0] != "Microsoft Office Professional Plus 2016" || rows[1][3] != "'=HYPERLINK(1)" || rows[1][4] != "all users" {
		t.Errorf("software CSV: %v", rows)
	}
	if _, p := adm.get("/software"); !strings.Contains(p, `href="/software.csv?q=&amp;area=0"`) {
		t.Error("software page lacks the CSV link")
	}
	if _, p := adm.get("/"); !strings.Contains(p, `href="/devices/devices.csv"`) || !strings.Contains(p, `value="csv"`) {
		t.Error("device list lacks the CSV link or bulk action")
	}
}
