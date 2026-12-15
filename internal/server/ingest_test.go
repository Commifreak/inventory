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

func TestNaturalCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.10", "1.9", 1}, {"0.80", "0.83", -1}, {"24.08", "24.08", 0}, {"2.5.32", "2.5.4", 1}, {"", "1", -1}, {"1.0a", "1.0b", -1}} {
		if got := naturalCompare(c.a, c.b); got != c.want {
			t.Errorf("naturalCompare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
