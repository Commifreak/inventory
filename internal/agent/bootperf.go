package agent

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// Boot performance: Windows Diagnostics-Performance events, systemd's
// "Startup finished" messages and "systemd-analyze blame". The parsers are
// shared and testable everywhere.

const (
	maxBoots   = 20
	maxSlowest = 10
	// sdStartupFinished is systemd's MESSAGE_ID of "Startup finished in …".
	sdStartupFinished = "b07a249cd024414a82dd00cd181378ff"
)

var sdSpanRe = regexp.MustCompile(`^([0-9.]+)(d|h|min|s|ms|us|µs)$`)

// parseSystemdSpan parses a systemd time span ("1min 2.345s", "812ms").
func parseSystemdSpan(s string) (int64, bool) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0, false
	}
	var ms float64
	for _, p := range f {
		m := sdSpanRe.FindStringSubmatch(p)
		if m == nil {
			return 0, false
		}
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return 0, false
		}
		ms += v * map[string]float64{"d": 86400000, "h": 3600000, "min": 60000, "s": 1000, "ms": 1, "us": 0.001, "µs": 0.001}[m[2]]
	}
	return int64(ms + 0.5), true
}

// parseStartupFinished reads "Startup finished in 3.512s (firmware) + 2.001s
// (loader) + 1.234s (kernel) + 8.123s (userspace) = 14.870s." (also the
// first line of "systemd-analyze").
func parseStartupFinished(msg string) (protocol.BootRecord, bool) {
	var r protocol.BootRecord
	_, rest, ok := strings.Cut(msg, "Startup finished in ")
	if !ok {
		return r, false
	}
	rest = strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0])
	parts, total, ok := strings.Cut(rest, " = ")
	if !ok {
		return r, false
	}
	if r.TotalMs, ok = parseSystemdSpan(strings.TrimSuffix(strings.TrimSpace(total), ".")); !ok {
		return r, false
	}
	for _, p := range strings.Split(parts, " + ") {
		span, name, ok := strings.Cut(strings.TrimSuffix(strings.TrimSpace(p), ")"), " (")
		if !ok {
			continue
		}
		if ms, ok := parseSystemdSpan(span); ok {
			r.Phases = append(r.Phases, protocol.BootPhase{Name: name, Ms: ms})
		}
	}
	return r, true
}

// parseStartupJournal reads the "Startup finished" messages of PID 1 from
// "journalctl -o short-iso"; the boot started total before the message.
func parseStartupJournal(out string) []protocol.BootRecord {
	var boots []protocol.BootRecord
	for _, l := range strings.Split(out, "\n") {
		ts, msg, ok := strings.Cut(l, " ")
		if !ok {
			continue
		}
		t, err := parseShortISO(ts)
		if err != nil {
			continue
		}
		if r, ok := parseStartupFinished(msg); ok {
			r.Time = t.Add(-time.Duration(r.TotalMs) * time.Millisecond)
			boots = append(boots, r)
		}
	}
	slices.Reverse(boots) // newest first
	if len(boots) > maxBoots {
		boots = boots[:maxBoots]
	}
	return boots
}

// parseBlame reads "systemd-analyze blame" ("1min 2.345s foo.service"),
// up to limit entries.
func parseBlame(out string, limit int) []protocol.BootDelay {
	var d []protocol.BootDelay
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if ms, ok := parseSystemdSpan(strings.Join(f[:len(f)-1], " ")); ok {
			d = append(d, protocol.BootDelay{Name: f[len(f)-1], Kind: "unit", Ms: ms})
		}
		if len(d) == limit {
			break
		}
	}
	return d
}

// bootUnits keeps the units whose last activation began during the boot:
// blame reports the latest activation of each unit, so services started
// or restarted later (timers, self-updates) would show up otherwise. show is
// "systemctl show -p Id,InactiveExitTimestampMonotonic <units>", finish the
// manager's FinishTimestampMonotonic (µs).
func bootUnits(d []protocol.BootDelay, show string, finish int64) []protocol.BootDelay {
	started := map[string]int64{}
	id := ""
	for _, l := range strings.Split(show, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "Id":
			id = v
		case "InactiveExitTimestampMonotonic":
			n, _ := strconv.ParseInt(v, 10, 64)
			started[id] = n
		}
	}
	var out []protocol.BootDelay
	for _, u := range d {
		if t, ok := started[u.Name]; ok && t > 0 && t <= finish {
			out = append(out, u)
		}
		if len(out) == maxSlowest {
			break
		}
	}
	return out
}

// diagPerfKinds names the Diagnostics-Performance degradation events.
var diagPerfKinds = map[int]string{101: "app", 102: "driver", 103: "service", 104: "core system", 105: "focus",
	106: "background optimization", 107: "machine policy", 108: "user policy", 109: "device", 110: "session manager"}

// windowsBootPerf evaluates Microsoft-Windows-Diagnostics-Performance/
// Operational events (wevtutil XML): 100 = boot with its duration, 101-110
// = what slowed it down. The data fields are names, not localized text.
func windowsBootPerf(out string) (*protocol.BootPerf, error) {
	var x evtXML
	if err := decodeEvtXML(out, &x); err != nil {
		return nil, err
	}
	bp := &protocol.BootPerf{}
	type degr struct {
		at time.Time
		d  protocol.BootDelay
	}
	var degrs []degr
	for _, e := range x.Events {
		data := map[string]string{}
		for _, d := range e.Data {
			data[d.Name] = strings.TrimSpace(d.Value)
		}
		ms := func(k string) int64 { v, _ := strconv.ParseInt(data[k], 10, 64); return v }
		created, _ := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
		switch id := e.System.EventID; {
		case id == 100:
			r := protocol.BootRecord{TotalMs: ms("BootTime"), AfterUpdate: strings.EqualFold(data["BootIsRebootAfterInstall"], "true")}
			if r.TotalMs <= 0 {
				continue
			}
			r.Time, _ = time.Parse(time.RFC3339Nano, data["BootStartTime"])
			if r.Time.IsZero() {
				r.Time = created.Add(-time.Duration(r.TotalMs) * time.Millisecond)
			}
			if v := ms("MainPathBootTime"); v > 0 {
				r.Phases = append(r.Phases, protocol.BootPhase{Name: "main path", Ms: v})
			}
			if v := ms("BootPostBootTime"); v > 0 {
				r.Phases = append(r.Phases, protocol.BootPhase{Name: "post boot", Ms: v})
			}
			bp.Boots = append(bp.Boots, r)
		case id > 100 && id <= 110:
			name := cmp.Or(data["FriendlyName"], data["Name"], diagPerfKinds[id])
			// Name is the file or service name ("services.exe", "WSearch");
			// FriendlyName is localized and often vague.
			file := data["Name"]
			if i := strings.LastIndexAny(file, `\/`); i >= 0 {
				file = file[i+1:]
			}
			if strings.EqualFold(file, name) {
				file = ""
			}
			delay := cmp.Or(ms("DegradationTime"), ms("TotalTime"))
			if delay > 0 {
				degrs = append(degrs, degr{created, protocol.BootDelay{Name: name, File: file, Kind: diagPerfKinds[id], Ms: delay}})
			}
		}
	}
	slices.SortFunc(bp.Boots, func(a, b protocol.BootRecord) int { return b.Time.Compare(a.Time) })
	if len(bp.Boots) > maxBoots {
		bp.Boots = bp.Boots[:maxBoots]
	}
	// Degradations of the latest boot Windows flagged any for: they are
	// logged after the boot started and before the next one.
	for i, b := range bp.Boots {
		var found []protocol.BootDelay
		for _, d := range degrs {
			if d.at.Before(b.Time) || (i > 0 && !d.at.Before(bp.Boots[i-1].Time)) {
				continue
			}
			if j := slices.IndexFunc(found, func(s protocol.BootDelay) bool { return s.Name == d.d.Name && s.Kind == d.d.Kind }); j >= 0 {
				found[j].Ms = max(found[j].Ms, d.d.Ms)
			} else {
				found = append(found, d.d)
			}
		}
		if len(found) > 0 {
			slices.SortStableFunc(found, func(a, b protocol.BootDelay) int { return cmp.Compare(b.Ms, a.Ms) })
			if len(found) > maxSlowest {
				found = found[:maxSlowest]
			}
			bp.Slowest, bp.SlowestBoot = found, b.Time
			break
		}
	}
	return bp, nil
}

// newestEvent returns time and ID of the first event in wevtutil XML output
// (queried newest first).
func newestEvent(out string) (time.Time, int) {
	var x evtXML
	if decodeEvtXML(out, &x) != nil || len(x.Events) == 0 {
		return time.Time{}, 0
	}
	e := x.Events[0]
	t, err := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
	if err != nil {
		return time.Time{}, 0
	}
	return t, e.System.EventID
}

// parseWevtutilLog reads "wevtutil gl <log>" (enabled, retention, maxSize)
// and "wevtutil gli <log>" (fileSize); the keys are not localized.
func parseWevtutilLog(gl, gli string) *protocol.EventLogStatus {
	kv := map[string]string{}
	for _, l := range strings.Split(gl+"\n"+gli, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	st := &protocol.EventLogStatus{}
	switch strings.ToLower(kv["enabled"]) {
	case "true":
		st.Enabled = ptrTo(true)
	case "false":
		st.Enabled = ptrTo(false)
	}
	st.Retain = strings.EqualFold(kv["retention"], "true")
	st.MaxBytes, _ = strconv.ParseUint(kv["maxSize"], 10, 64)
	st.FileBytes, _ = strconv.ParseUint(kv["fileSize"], 10, 64)
	if st.Enabled == nil && st.MaxBytes == 0 {
		return nil
	}
	return st
}
