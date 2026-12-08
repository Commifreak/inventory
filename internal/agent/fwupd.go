package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// fwupd ("fwupdmgr … --json") parsers, testable everywhere. Field types
// differ between fwupd versions (booleans as strings, numbers as strings),
// so the JSON is read loosely.

type fwObj map[string]any

func (o fwObj) str(k string) string {
	switch v := o[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (o fwObj) num(k string) int64 {
	switch v := o[k].(type) {
	case float64:
		return int64(v)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return n
	}
	return 0
}

func (o fwObj) boolean(k string) bool {
	switch v := o[k].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	}
	return false
}

func (o fwObj) strs(k string) []string {
	var out []string
	if l, ok := o[k].([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func (o fwObj) objs(k string) []fwObj {
	var out []fwObj
	if l, ok := o[k].([]any); ok {
		for _, v := range l {
			if m, ok := v.(map[string]any); ok {
				out = append(out, fwObj(m))
			}
		}
	}
	return out
}

func (o fwObj) unix(keys ...string) time.Time {
	for _, k := range keys {
		if n := o.num(k); n > 0 {
			return time.Unix(n, 0)
		}
	}
	return time.Time{}
}

func parseFwObj(out string) (fwObj, error) {
	out = strings.TrimSpace(out)
	if i := strings.IndexByte(out, '{'); i > 0 {
		out = out[i:] // warnings printed before the JSON
	}
	var o map[string]any
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		return nil, fmt.Errorf("parse fwupd output: %w", err)
	}
	return fwObj(o), nil
}

// fwupdDevices merges "get-devices" with "get-updates" (newest upgrade per
// device). Devices without a version (composite parents) are skipped.
func fwupdDevices(devicesOut, updatesOut string) ([]protocol.FirmwareDevice, error) {
	devs, err := parseFwObj(devicesOut)
	if err != nil {
		return nil, err
	}
	updates := map[string]*protocol.FirmwareRelease{}
	if upd, err := parseFwObj(updatesOut); err == nil {
		for _, d := range upd.objs("Devices") {
			rels := d.objs("Releases")
			if len(rels) == 0 {
				continue
			}
			r := rels[0]
			for _, c := range rels {
				if slices.Contains(c.strs("Flags"), "is-upgrade") {
					r = c
					break
				}
			}
			updates[d.str("DeviceId")] = &protocol.FirmwareRelease{Version: r.str("Version"), Summary: r.str("Summary"),
				Urgency: r.str("Urgency"), Released: r.unix("Created"), Issues: r.strs("Issues")}
		}
	}
	var out []protocol.FirmwareDevice
	for _, d := range devs.objs("Devices") {
		if d.str("Version") == "" {
			continue
		}
		out = append(out, protocol.FirmwareDevice{Name: cmp.Or(d.str("Name"), d.str("Summary"), "unknown device"), Vendor: d.str("Vendor"),
			Version: d.str("Version"), Updatable: slices.Contains(d.strs("Flags"), "updatable"), Update: updates[d.str("DeviceId")]})
	}
	return out, nil
}

// fwupdRemotes returns the newest metadata time of the enabled download
// remotes and whether any is enabled. Without a time in the JSON, cacheTime
// gives the modification time of the remote's metadata file.
func fwupdRemotes(out string, cacheTime func(path string) time.Time) (time.Time, bool) {
	o, err := parseFwObj(out)
	if err != nil {
		return time.Time{}, true // unknown: do not claim that none is enabled
	}
	var newest time.Time
	enabled := false
	for _, r := range o.objs("Remotes") {
		if !r.boolean("Enabled") || !strings.EqualFold(r.str("Kind"), "download") {
			continue
		}
		enabled = true
		t := r.unix("ModificationTime", "Mtime", "Modified")
		if t.IsZero() && cacheTime != nil && r.str("FilenameCache") != "" {
			t = cacheTime(r.str("FilenameCache"))
		}
		if t.After(newest) {
			newest = t
		}
	}
	return newest, enabled
}

// fwupdHistory reads "get-history": the version a device was updated to (or
// that failed), newest first.
func fwupdHistory(out string) []protocol.FirmwareHistory {
	o, err := parseFwObj(out)
	if err != nil {
		return nil
	}
	var h []protocol.FirmwareHistory
	for _, d := range o.objs("Devices") {
		e := protocol.FirmwareHistory{Name: cmp.Or(d.str("Name"), "unknown device"), Version: d.str("Version"),
			State: fwupdUpdateState(d.str("UpdateState")), Error: d.str("UpdateError"), Time: d.unix("Modified", "Created")}
		if rels := d.objs("Releases"); len(rels) > 0 && rels[0].str("Version") != "" {
			e.Version = rels[0].str("Version")
		}
		if e.State != "" {
			h = append(h, e)
		}
	}
	slices.SortStableFunc(h, func(a, b protocol.FirmwareHistory) int { return b.Time.Compare(a.Time) })
	if len(h) > 20 {
		h = h[:20]
	}
	return h
}

// fwupdUpdateState names FwupdUpdateState; fwupd 2.x writes the number.
func fwupdUpdateState(s string) string {
	if name, ok := map[string]string{"0": "unknown", "1": "pending", "2": "success", "3": "failed", "4": "needs-reboot", "5": "failed-transient"}[s]; ok {
		return name
	}
	return s
}

var hsiRe = regexp.MustCompile(`^(HSI:\d)(!?)(?:\s*\(v?([^)]+)\))?`)

// fwupdSecurity reads "fwupdmgr security --json".
func fwupdSecurity(out string) *protocol.HSIInfo {
	o, err := parseFwObj(out)
	if err != nil {
		return nil
	}
	attrs := o.objs("SecurityAttributes")
	m := hsiRe.FindStringSubmatch(o.str("HostSecurityId"))
	if m == nil && len(attrs) == 0 {
		return nil
	}
	hsi := &protocol.HSIInfo{}
	runtimeIssue := false
	if m != nil {
		hsi.Level, hsi.RuntimeIssue, hsi.Version = m[1], m[2] == "!", m[3]
	}
	for _, a := range attrs {
		id := a.str("AppstreamId")
		if id == "" {
			continue
		}
		name := a.str("Name")
		if name == "" {
			name = id[strings.LastIndexByte(id, '.')+1:]
		}
		flags := a.strs("Flags")
		if slices.Contains(flags, "obsoleted") {
			continue
		}
		hsi.Attributes = append(hsi.Attributes, protocol.HSIAttribute{ID: id, Name: name, Level: int(a.num("HsiLevel")),
			Result: a.str("HsiResult"), Success: slices.Contains(flags, "success")})
		if slices.Contains(flags, "runtime-issue") && !slices.Contains(flags, "success") {
			runtimeIssue = true
		}
	}
	if hsi.Level == "" {
		// fwupd 2.x has no HostSecurityId in its JSON: a level counts when all
		// of its checks and those of the lower levels pass.
		level := 0
		for l := 1; l <= 4; l++ {
			if slices.ContainsFunc(hsi.Attributes, func(a protocol.HSIAttribute) bool { return a.Level == l && !a.Success }) {
				break
			}
			level = l
		}
		hsi.Level, hsi.RuntimeIssue = fmt.Sprintf("HSI:%d", level), runtimeIssue
	}
	return hsi
}
