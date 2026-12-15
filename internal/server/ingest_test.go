package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

func TestSoftwareChanges(t *testing.T) {
	sw := func(name, ver string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: name, Version: ver, Source: "registry", Scope: "machine"}
	}
	summary := func(prev, cur []protocol.SoftwareItem) []string {
		var out []string
		for _, c := range softwareChanges(prev, cur) {
			out = append(out, fmt.Sprintf("%s %s %s>%s", c.Change, c.Name, c.VersionOld, c.VersionNew))
		}
		return out
	}
	cases := []struct {
		name      string
		prev, cur []protocol.SoftwareItem
		want      []string
	}{
		{"unchanged", []protocol.SoftwareItem{sw("A", "1")}, []protocol.SoftwareItem{sw("A", "1")}, nil},
		{"update", []protocol.SoftwareItem{sw("A", "1")}, []protocol.SoftwareItem{sw("A", "2")}, []string{"updated A 1>2"}},
		{"install and remove", []protocol.SoftwareItem{sw("A", "1")}, []protocol.SoftwareItem{sw("B", "1")}, []string{"installed B >1", "removed A 1>"}},
		// Two uninstall entries with the same name must not produce a
		// change on every report, regardless of their order.
		{"duplicate unchanged", []protocol.SoftwareItem{sw("A", "26"), sw("A", "25")}, []protocol.SoftwareItem{sw("A", "25"), sw("A", "26")}, nil},
		{"duplicate one updated", []protocol.SoftwareItem{sw("A", "26"), sw("A", "25")}, []protocol.SoftwareItem{sw("A", "27"), sw("A", "25")}, []string{"updated A 26>27"}},
		{"duplicate entry removed", []protocol.SoftwareItem{sw("A", "26"), sw("A", "25")}, []protocol.SoftwareItem{sw("A", "26")}, []string{"removed A 25>"}},
		{"duplicate entry added", []protocol.SoftwareItem{sw("A", "26")}, []protocol.SoftwareItem{sw("A", "26"), sw("A", "25")}, []string{"installed A >25"}},
	}
	for _, tc := range cases {
		got := summary(tc.prev, tc.cur)
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestIngestBadSection: a section the server cannot decode is stored as an
// error; the other sections of the report are kept.
func TestIngestBadSection(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	now := time.Now().UTC().Format(time.RFC3339)
	rep := map[string]any{"agent_version": "1.0.0", "sections": map[string]any{
		protocol.CollectSystem:   json.RawMessage(`{"collected_at":"` + now + `","data":{"os":"not an object"}}`),
		protocol.CollectSoftware: json.RawMessage(`{"collected_at":"` + now + `","data":{"items":[{"name":"bash","version":"5.2"}]}}`),
		protocol.CollectSMART:    json.RawMessage(`"not a section"`),
	}}
	if code := postJSON(t, ts.URL+protocol.APIPrefix+"/report", er.Credential, rep, nil); code != 200 {
		t.Fatalf("report: %d", code)
	}
	snaps, _ := s.store.Snapshots(ctx, er.DeviceID)
	if sw := snaps[protocol.CollectSoftware]; sw == nil || !strings.Contains(string(sw.Data), "bash") {
		t.Errorf("software not stored: %+v", sw)
	}
	if sys := snaps[protocol.CollectSystem]; sys == nil || !strings.Contains(sys.Error, "could not read") || len(sys.Data) != 0 {
		t.Errorf("system: %+v", sys)
	}
	if snaps[protocol.CollectSMART] != nil {
		t.Error("unreadable section stored")
	}
}

func TestTruncateUTF8(t *testing.T) {
	if got := truncate("Größe", 3); got != "Gr" {
		t.Errorf("truncate: %q", got)
	}
	if got := truncate("abc", 5); got != "abc" {
		t.Errorf("truncate: %q", got)
	}
}

// TestPrune: history, SMART history and audit log have their own periods;
// a zero cutoff keeps the data.
func TestPrune(t *testing.T) {
	s, ts, _ := newTestServer(t)
	ctx := context.Background()
	toks, _ := s.store.ListTokens(ctx)
	er := enroll(t, ts, toks[0].Token, protocol.Identity{Hostname: "PC", OS: "windows", Arch: "amd64", HardwareID: "HW"})
	old := time.Now().AddDate(-3, 0, 0).Unix()
	for _, q := range []string{
		`INSERT INTO events(device_id, key, kind, ts, received_at) VALUES(?, 'old', 'bluescreen', ?, ?)`,
		`INSERT INTO smart_history(device_id, serial, day, ts) VALUES(?, 'S1', '2023-01-01', ?)`,
		`INSERT INTO smart_history(device_id, serial, day, ts) VALUES(?, 'GONE', '2023-01-01', ?)`,
	} {
		args := []any{er.DeviceID, old}
		if strings.HasPrefix(q, "INSERT INTO events") {
			args = append(args, old)
		}
		if _, err := s.store.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// S1 is still reported: a current entry besides the old one.
	if _, err := s.store.DB.ExecContext(ctx, `INSERT INTO smart_history(device_id, serial, day, ts) VALUES(?, 'S1', '2026-12-15', ?)`, er.DeviceID, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.DB.ExecContext(ctx, `INSERT INTO audit_log(ts, action) VALUES(?, 'old')`, old); err != nil {
		t.Fatal(err)
	}
	g := s.generalSettings(ctx)
	if err := s.store.Prune(ctx, cutoff(g.RetentionDays), cutoff(g.SmartRetentionDays), cutoff(4*365)); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		var n int
		_ = s.store.DB.QueryRowContext(ctx, q).Scan(&n)
		return n
	}
	if n := count(`SELECT COUNT(*) FROM events WHERE key='old'`); n != 0 {
		t.Errorf("old event kept: %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM smart_history WHERE serial='S1'`); n != 2 {
		t.Errorf("SMART history of a reported disk removed (default: keep for ever): %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM smart_history WHERE serial='GONE'`); n != 0 {
		t.Errorf("SMART history of a disk not reported for a year kept: %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM audit_log WHERE action='old'`); n != 1 {
		t.Errorf("audit entry within its period removed: %d", n)
	}
	if err := s.store.Prune(ctx, cutoff(g.RetentionDays), cutoff(g.SmartRetentionDays), cutoff(g.AuditRetentionDays)); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT COUNT(*) FROM audit_log WHERE action='old'`); n != 0 {
		t.Errorf("audit entry older than 2 years kept: %d", n)
	}
}
