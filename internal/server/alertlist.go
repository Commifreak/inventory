package server

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// Alert messages are stored as one line (web UI, webhooks). Mails and
// Telegram show alerts that consist of several entries – event rules, failed
// updates – as a list instead: this file builds that form.

// alertList is the structured form of an alert's message.
type alertList struct {
	Lead  string // "2 new autostart entries since the last notification:"
	Items []alertItem
	Total string // "10 in the last 7 days" ("" = the lead says it)
	Tab   string // device tab with all entries
}

// alertItem is one entry: its name, details, and a path or command.
type alertItem struct{ Name, Info, Code string }

const mailListItems = 10 // entries per alert in a mail

// eventRule is a rule that alerts on events within a time window.
type eventRule struct {
	rule, kind, label string // label: singular/plural form in stored messages
	one, many         string // nouns for mails and Telegram
}

var eventRules = []eventRule{
	{"bluescreen", protocol.EventBluescreen, "bluescreen(s)", "bluescreen", "bluescreens"},
	{"disk_errors", protocol.EventDiskError, "disk error event(s)", "disk error event", "disk error events"},
	{"gpu_errors", protocol.EventGPUError, "graphics driver crash(es)", "graphics driver crash", "graphics driver crashes"},
	{"oom", protocol.EventOOM, "out-of-memory kill(s)", "out-of-memory kill", "out-of-memory kills"},
	{"undervoltage", protocol.EventUndervoltage, "undervoltage event(s)", "undervoltage event", "undervoltage events"},
	{"malware_detected", protocol.EventMalware, "malware detection(s)", "malware detection", "malware detections"},
	{"admin_added", protocol.EventAdminAdded, "new local administrator(s)", "new local administrator", "new local administrators"},
	{"autostart_added", protocol.EventAutostartAdded, "new autostart entry/entries", "new autostart entry", "new autostart entries"},
	{"defender_exclusion_added", protocol.EventDefenderExclusion, "new Defender exclusion(s)", "new Defender exclusion", "new Defender exclusions"},
	{"software_installed", protocol.EventSoftwareInstalled, "newly installed program(s)", "newly installed program", "newly installed programs"},
	{"device_enrolled", protocol.EventDeviceEnrolled, "enrollment(s)", "enrollment", "enrollments"},
	{"policy_reapplied", protocol.EventPolicyReapplied, "re-applied setting(s)", "re-applied setting", "re-applied settings"},
}

func eventRuleFor(rule string) (eventRule, bool) {
	i := slices.IndexFunc(eventRules, func(r eventRule) bool { return r.rule == rule })
	if i < 0 {
		return eventRule{}, false
	}
	return eventRules[i], true
}

func (r eventRule) count(n int) string {
	if n == 1 {
		return "1 " + r.one
	}
	return fmt.Sprintf("%d %s", n, r.many)
}

// lastHours returns "the last 7 days", "the last 24 hours", "the last hour".
func lastHours(hours float64) string {
	h := int(math.Round(hours))
	switch {
	case h == 1:
		return "the last hour"
	case h >= 48 && h%24 == 0:
		return fmt.Sprintf("the last %d days", h/24)
	}
	return fmt.Sprintf("the last %d hours", h)
}

// eventList describes the n events of a rule's time window.
func (r eventRule) eventList(n int, evs []store.Event, hours float64, hostname string) *alertList {
	return &alertList{Lead: r.count(n) + " in " + lastHours(hours), Items: r.items(evs, hostname), Tab: "events"}
}

// newEventList describes the events received since the last notification.
func (r eventRule) newEventList(evs []store.Event, total int, hours float64, hostname string) *alertList {
	return &alertList{Lead: r.count(len(evs)) + " since the last notification", Items: r.items(evs, hostname),
		Total: fmt.Sprintf("%d in %s", total, lastHours(hours)), Tab: "events"}
}

func (r eventRule) items(evs []store.Event, hostname string) []alertItem {
	switch r.kind {
	case protocol.EventGPUError, protocol.EventUndervoltage:
		return groupedItems(evs)
	case protocol.EventDiskError:
		return diskErrorItems(evs)
	}
	out := make([]alertItem, 0, len(evs))
	for _, e := range evs {
		out = append(out, eventItem(e, hostname))
	}
	return out
}

// text joins the events for the alert's one-line message.
func (r eventRule) text(evs []store.Event) string {
	if r.kind != protocol.EventDiskError {
		return joinEventMessages(evs)
	}
	var parts []store.Event
	for _, it := range diskErrorItems(evs) {
		msg := it.Name
		if it.Code != "" {
			msg += ": " + it.Code
		}
		parts = append(parts, store.Event{Message: msg})
	}
	return joinEventMessages(parts)
}

// similarRe matches the agent's note on repeated events ("(+5 similar)").
var similarRe = regexp.MustCompile(` \(\+(\d+) similar\)$`)

// diskErrorItems lists each disk once with its number of errors and the
// latest one: the lines differ in sector or tag number. evs are sorted
// newest first.
func diskErrorItems(evs []store.Event) []alertItem {
	var out []alertItem
	index, count := map[string]int{}, map[string]int{}
	for _, e := range evs {
		n := 1
		if m := similarRe.FindStringSubmatch(e.Message); m != nil {
			more, _ := strconv.Atoi(m[1])
			n += more
		}
		key := e.Disk
		if key == "" {
			key = e.Message
		}
		if _, ok := index[key]; !ok {
			index[key] = len(out)
			it := alertItem{Name: e.Disk, Info: e.Time.Format("2006-01-02 15:04"), Code: similarRe.ReplaceAllString(e.Message, "")}
			if e.Disk == "" {
				it.Name, it.Code = it.Code, ""
			}
			out = append(out, it)
		}
		count[key] += n
	}
	for key, i := range index {
		if n := count[key]; n > 1 {
			out[i].Info = fmt.Sprintf("%d errors · latest %s", n, out[i].Info)
		}
	}
	return out
}

// linuxDiskRe matches Linux disk and partition names ("sdb", "sda1",
// "nvme0n1p2"); group 1 is the disk as smartctl names it (nvme0).
var linuxDiskRe = regexp.MustCompile(`^(?:(sd[a-z]+)\d*|(nvme\d+)(?:n\d+(?:p\d+)?)?|(mmcblk\d+)(?:p\d+)?)$`)

// nameEventDisks adds the model to the disks of Linux events ("sdb" →
// "sdb – WDC WD40EFRX"). Windows agents name the disk themselves. Device names
// can change with every boot, so older events keep the bare name; the serial
// number is left out because "sdb" may be another disk of the same model
// after a hot swap.
func nameEventDisks(evs []store.Event, snaps map[string]*store.Snapshot) {
	smart, ok := decodeSnap[protocol.SmartData](snaps, protocol.CollectSMART)
	if !ok {
		return
	}
	sys, ok := decodeSnap[protocol.SystemInfo](snaps, protocol.CollectSystem)
	if !ok || sys.OS.BootTime.IsZero() {
		return
	}
	for i := range evs {
		if evs[i].Time.Before(sys.OS.BootTime) {
			continue
		}
		m := linuxDiskRe.FindStringSubmatch(evs[i].Disk)
		if m == nil {
			continue
		}
		for _, dk := range smart.Disks {
			if strings.TrimPrefix(dk.Device, "/dev/") == m[1]+m[2]+m[3] && dk.Model != "" {
				evs[i].Disk += " – " + dk.Model
				if dk.System {
					evs[i].Disk += " (system disk)"
				}
				break
			}
		}
	}
}

// groupedItems lists events with the same message once (a graphics driver
// that keeps crashing); evs are sorted newest first.
func groupedItems(evs []store.Event) []alertItem {
	var out []alertItem
	index, count := map[string]int{}, map[string]int{}
	for _, e := range evs {
		k := similarRe.ReplaceAllString(e.Message, "")
		if _, ok := index[k]; !ok {
			index[k] = len(out)
			out = append(out, eventItem(e, ""))
		}
		count[k]++
	}
	for k, i := range index {
		if n := count[k]; n > 1 {
			out[i].Name, out[i].Info = k, fmt.Sprintf("%d× · latest %s", n, out[i].Info)
		}
	}
	return out
}

// runKeyRe matches the registry Run keys ("HKCU\…\CurrentVersion\Run").
var runKeyRe = regexp.MustCompile(`^HK[^\\]*\\.*\\Run$`)

// eventItem is the list entry of an event.
func eventItem(e store.Event, hostname string) alertItem {
	info := e.Info
	if info == nil {
		info = parseEventInfo(e.Kind, e.Message)
	}
	details, who := slices.Clone(info.Details), ""
	if info.User != "" {
		who = "user " + info.User
		if dom, name, ok := strings.Cut(info.User, `\`); ok && strings.EqualFold(dom, hostname) {
			who = "user " + name
		}
	}
	switch e.Kind {
	case protocol.EventAutostartAdded:
		if len(details) > 0 && runKeyRe.MatchString(details[0]) {
			details[0] = "Run key"
			if who == "" {
				who = "all users"
			}
		}
	case protocol.EventSoftwareInstalled, protocol.EventAdminAdded, protocol.EventDefenderExclusion, protocol.EventPolicyReapplied:
		// Found by comparing reports: the time says little.
	default:
		who = joinInfo(who, e.Time.Format("2006-01-02 15:04"))
	}
	return alertItem{Name: info.Name, Info: joinInfo(append(details, who)...), Code: info.Code}
}

var (
	stopCodeRe   = regexp.MustCompile(`\b0x[0-9a-fA-F]{8}\b`)
	oomProcessRe = regexp.MustCompile(`(?i)killed process \d+ \(([^)]+)\)`)
)

// undervoltageNow ends the message of an undervoltage alert.
const undervoltageNow = " Undervoltage is present right now."

// parseEventInfo takes the message of an event without stored parts apart:
// events from agents (the message is the name) and those stored before
// migration 0017. The latter leave the rules' time windows within weeks, so
// the cases below can go in a later release; new kinds need none.
func parseEventInfo(kind, msg string) *store.EventInfo {
	switch kind {
	case protocol.EventAutostartAdded:
		// "New autostart entry: NAME (LOCATION[, SCOPE]) – COMMAND"
		s := strings.TrimPrefix(msg, "New autostart entry: ")
		code := ""
		if i := strings.Index(s, ") – "); i >= 0 {
			s, code = s[:i+1], s[i+len(") – "):]
		}
		name, loc, ok := cutParen(s)
		if !ok {
			return &store.EventInfo{Name: s, Code: code}
		}
		loc, user := cutUser(loc)
		return &store.EventInfo{Name: name, Details: []string{loc}, User: user, Code: code}
	case protocol.EventSoftwareInstalled:
		// "New software: NAME VERSION (PUBLISHER)[, SCOPE]"
		s, user := cutUser(strings.TrimPrefix(msg, "New software: "))
		if name, pub, ok := cutParen(s); ok {
			return &store.EventInfo{Name: name, Details: []string{pub}, User: user}
		}
		return &store.EventInfo{Name: s, User: user}
	case protocol.EventMalware:
		// "Microsoft Defender detected THREAT (SEVERITY) – STATUS: RESOURCES"
		threat, rest, _ := strings.Cut(strings.TrimPrefix(msg, "Microsoft Defender detected "), " – ")
		status, res, _ := strings.Cut(rest, ": ")
		name, sev, _ := cutParen(threat)
		return &store.EventInfo{Name: name, Details: []string{sev, status}, Code: threatPaths(strings.Split(res, ", "))}
	case protocol.EventBluescreen:
		// "The computer has rebooted from a bugcheck.  The bugcheck was: 0x0000009f (0x…" (localized)
		if code := stopCodeRe.FindString(msg); code != "" {
			return &store.EventInfo{Name: "Stop code " + code, Code: msg}
		}
	case protocol.EventOOM:
		// "Out of memory: Killed process 1234 (java) total-vm:…"
		if m := oomProcessRe.FindStringSubmatch(msg); m != nil {
			return &store.EventInfo{Name: m[1], Code: msg}
		}
	case protocol.EventAdminAdded:
		return &store.EventInfo{Name: strings.TrimPrefix(msg, "New local administrator: ")}
	case protocol.EventDefenderExclusion:
		return &store.EventInfo{Name: strings.TrimPrefix(msg, "New Microsoft Defender exclusion: ")}
	case protocol.EventDeviceEnrolled:
		// "New device enrolled: HOST (OS/ARCH, agent V) with token "T" from IP – signed in: U"
		s, again := strings.CutPrefix(msg, "Device re-enrolled (agent installed again): ")
		s = strings.TrimPrefix(s, "New device enrolled: ")
		host, rest, _ := strings.Cut(s, " (")
		platform, rest, ok := strings.Cut(rest, ") with ")
		if !ok {
			return &store.EventInfo{Name: s}
		}
		origin, signedIn, _ := strings.Cut(rest, " – ")
		info := &store.EventInfo{Name: host, Details: []string{platform, origin, signedIn}}
		if again {
			info.Details = append([]string{"agent installed again"}, info.Details...)
		}
		return info
	case protocol.EventPolicyReapplied:
		name, why, _ := strings.Cut(strings.TrimPrefix(msg, "Policy re-applied: "), " – ")
		return &store.EventInfo{Name: name, Details: []string{why}}
	}
	return &store.EventInfo{Name: msg}
}

// cutUser splits off the scope ", user:NAME" at the end.
func cutUser(s string) (rest, user string) {
	if i := strings.LastIndex(s, ", user:"); i >= 0 {
		return s[:i], s[i+len(", user:"):]
	}
	return s, ""
}

func joinInfo(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), " · ")
}

// cutParen splits "NAME (X)" at the parenthesis the last ")" closes; X may
// contain parentheses itself ("Scheduled task (at logon)").
func cutParen(s string) (name, inner string, ok bool) {
	if !strings.HasSuffix(s, ")") {
		return s, "", false
	}
	depth := 0
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ')':
			depth++
		case '(':
			if depth--; depth == 0 {
				if i < 2 || s[i-1] != ' ' {
					return s, "", false
				}
				return s[:i-1], s[i+1 : len(s)-1], true
			}
		}
	}
	return s, "", false
}

// threatSchemeRe matches Defender's resource type ("containerfile:_C:\…").
var threatSchemeRe = regexp.MustCompile(`^[a-z]{2,}:_`)

// threatPaths shortens Defender's resource list to the affected files: no
// type prefix, no parts inside of archives ("a.zip->b.com"), no duplicates.
func threatPaths(res []string) string {
	var out []string
	for _, p := range res {
		p, _, _ = strings.Cut(threatSchemeRe.ReplaceAllString(p, ""), "->")
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return strings.Join(out, ", ")
}

func failedUpdates(n int) string { return plural(n, "failed update") }

var (
	failedUpdatesRe = regexp.MustCompile(`^(\d+) update\(s\) failed: `)
	eventCountRe    = regexp.MustCompile(`^(\d+) .* in the last (\d+) hours\.`)
)

// shortMessage is the message of an open alert without its entries, for
// places that only name the alerts (weekly summary, resolved updates).
func shortMessage(rule, msg string) string {
	if rule == "updates_failed" {
		if m := failedUpdatesRe.FindStringSubmatch(msg); m != nil {
			n, _ := strconv.Atoi(m[1])
			return failedUpdates(n) + "."
		}
	}
	if r, ok := eventRuleFor(rule); ok {
		// Up to the first sentence; the entries follow it.
		first, _, _ := strings.Cut(msg, ". ")
		if m := eventCountRe.FindStringSubmatch(strings.TrimSuffix(first, ".") + "."); m != nil {
			n, _ := strconv.Atoi(m[1])
			h, _ := strconv.ParseFloat(m[2], 64)
			short := r.count(n) + " in " + lastHours(h) + "."
			if strings.HasSuffix(msg, undervoltageNow) {
				short += undervoltageNow
			}
			return short
		}
	}
	return msg
}

// resolvedText says why an alert closed: the old message must not read as
// if it still applied.
func resolvedText(a store.Alert, rc RuleConfig, disabled bool) string {
	if disabled {
		return "The alert rule was turned off."
	}
	if r, ok := eventRuleFor(a.Rule); ok && rc.Params["hours"] > 0 {
		if m := int(rc.Params["min"]); m > 1 {
			return fmt.Sprintf("Fewer than %d %s in %s.", m, r.many, lastHours(rc.Params["hours"]))
		}
		return fmt.Sprintf("No %s in %s.", r.many, lastHours(rc.Params["hours"]))
	}
	return "Was: " + shortMessage(a.Rule, a.Message)
}

// openPeriod is the time a resolved alert was open.
func openPeriod(from, to time.Time) string {
	if to.IsZero() {
		return "open since " + from.Format("2006-01-02 15:04")
	}
	end := to.Format("2006-01-02 15:04")
	if to.Format("2006-01-02") == from.Format("2006-01-02") {
		end = to.Format("15:04")
	}
	return fmt.Sprintf("%s – %s · open for %s", from.Format("2006-01-02 15:04"), end, humanDuration(to.Sub(from)))
}
