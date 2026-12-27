package agent

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// mdArrays reads the Linux software RAID arrays from sysfs (sys = "/sys").
// Containers (IMSM/DDF metadata) are left out; their volumes are listed.
func mdArrays(sys string) []protocol.RAIDArray {
	dirs, _ := filepath.Glob(filepath.Join(sys, "block", "md*", "md"))
	sort.Strings(dirs)
	var out []protocol.RAIDArray
	for _, md := range dirs {
		name := filepath.Base(filepath.Dir(md))
		a := protocol.RAIDArray{Name: name, Level: readTrim(filepath.Join(md, "level")), State: readTrim(filepath.Join(md, "array_state"))}
		if a.Level == "" || a.Level == "container" {
			continue
		}
		a.RaidDisks, _ = strconv.Atoi(readTrim(filepath.Join(md, "raid_disks")))
		a.Degraded, _ = strconv.Atoi(readTrim(filepath.Join(md, "degraded")))
		if sectors, err := strconv.ParseUint(readTrim(filepath.Join(sys, "block", name, "size")), 10, 64); err == nil {
			a.SizeBytes = sectors * 512
		}
		a.SyncAction = readTrim(filepath.Join(md, "sync_action"))
		a.LastSyncAction = readTrim(filepath.Join(md, "last_sync_action"))
		// sync_completed: "none" or "done / total" (sectors).
		if f := strings.Split(readTrim(filepath.Join(md, "sync_completed")), "/"); len(f) == 2 {
			done, e1 := strconv.ParseFloat(strings.TrimSpace(f[0]), 64)
			total, e2 := strconv.ParseFloat(strings.TrimSpace(f[1]), 64)
			if e1 == nil && e2 == nil && total > 0 {
				p := float64(int(done/total*1000)) / 10
				a.SyncPercent = &p
			}
		}
		if n, err := strconv.ParseInt(readTrim(filepath.Join(md, "mismatch_cnt")), 10, 64); err == nil {
			a.MismatchCount = &n
		}
		members, _ := filepath.Glob(filepath.Join(md, "dev-*"))
		sort.Strings(members)
		for _, m := range members {
			mem := protocol.RAIDMember{Device: strings.TrimPrefix(filepath.Base(m), "dev-"), State: readTrim(filepath.Join(m, "state"))}
			if n, err := strconv.ParseInt(readTrim(filepath.Join(m, "errors")), 10, 64); err == nil {
				mem.Errors = &n
			}
			mem.BadBlocks, mem.BadSectors = parseMDBadBlocks(readTrim(filepath.Join(m, "bad_blocks")))
			a.Members = append(a.Members, mem)
		}
		out = append(out, a)
	}
	return out
}

// parseMDBadBlocks reads a member's bad_blocks file ("sector length" per
// line); at most 20 ranges are kept, the total counts all.
func parseMDBadBlocks(s string) ([]protocol.RAIDBadBlock, int64) {
	var out []protocol.RAIDBadBlock
	var total int64
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue
		}
		sec, e1 := strconv.ParseInt(f[0], 10, 64)
		n, e2 := strconv.ParseInt(f[1], 10, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		total += n
		if len(out) < 20 {
			out = append(out, protocol.RAIDBadBlock{Sector: sec, Length: n})
		}
	}
	return out, total
}

var (
	mdCheckStartRe = regexp.MustCompile(`md: data-check of RAID array (md\w+)`)
	mdCheckDoneRe  = regexp.MustCompile(`md: (md\w+): data-check done`)
	// Debian/Ubuntu's mdcheck script checks in 6-hour slices and logs each:
	// "checking /dev/md126 from 0" (a new check; a continuation names the
	// sector it resumes at), "pause checking …", "finished checking …".
	// Ubuntu 26.04 (kernel 7.0) logs no kernel message for these checks.
	mdcheckStartRe = regexp.MustCompile(`mdcheck\[\d+\]: checking /dev/(md\w+) from 0\s*$`)
	mdcheckDoneRe  = regexp.MustCompile(`mdcheck\[\d+\]: finished checking /dev/(md\w+)`)
)

// parseMDCheckLog reads the start and end of RAID checks (scrubs) from the
// journal ("-o short-iso"): kernel messages and those of the mdcheck script.
// since is the oldest line (how far back the log reaches).
func parseMDCheckLog(out string) (start, done map[string]time.Time, since time.Time) {
	start, done = map[string]time.Time{}, map[string]time.Time{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.SplitN(l, " ", 2)
		if len(f) < 2 {
			continue
		}
		t, err := parseShortISO(f[0])
		if err != nil {
			continue
		}
		if since.IsZero() {
			since = t
		}
		if m := mdCheckDoneRe.FindStringSubmatch(f[1]); m != nil {
			done[m[1]] = t
		} else if m := mdcheckDoneRe.FindStringSubmatch(f[1]); m != nil {
			done[m[1]] = t
		} else if m := mdCheckStartRe.FindStringSubmatch(f[1]); m != nil {
			start[m[1]] = t
		} else if m := mdcheckStartRe.FindStringSubmatch(f[1]); m != nil {
			start[m[1]] = t
		}
	}
	return start, done, since
}

// addMDCheckHistory fills in the last checks from the journal (120 days).
func addMDCheckHistory(ctx context.Context, arrays []protocol.RAIDArray) {
	if len(arrays) == 0 || !hasCmd("journalctl") {
		return
	}
	// _TRANSPORT=kernel instead of -k: -k implies -b (current boot only);
	// "+" adds the lines of the mdcheck script (OR).
	out, err := runCmd(ctx, "journalctl", "_TRANSPORT=kernel", "+", "SYSLOG_IDENTIFIER=mdcheck", "-q", "--no-pager", "-o", "short-iso", "--since=-120d")
	if err != nil {
		return
	}
	start, done, since := parseMDCheckLog(out)
	for i := range arrays {
		a := &arrays[i]
		a.LastCheck, a.LastCheckStart, a.LogSince = done[a.Name], start[a.Name], since
	}
}

// nameRAIDMembers adds the disks of the members, read at the same time.
func nameRAIDMembers(arrays []protocol.RAIDArray, s DiskSighting) {
	for i := range arrays {
		for j := range arrays[i].Members {
			m := &arrays[i].Members[j]
			k := s.Disks[physicalDisk(m.Device)]
			m.Disk, m.Serial = k.Name, k.ID
		}
	}
}

// linuxRAID returns the md arrays with their check history.
func linuxRAID(ctx context.Context) []protocol.RAIDArray {
	if _, err := os.Stat("/proc/mdstat"); err != nil {
		return nil
	}
	arrays := mdArrays("/sys")
	if len(arrays) > 0 {
		nameRAIDMembers(arrays, linuxSighting(lsblk(ctx), diskPorts("/sys"), ""))
	}
	addMDCheckHistory(ctx, arrays)
	next, source := nextMDCheck(ctx, time.Now())
	for i := range arrays {
		arrays[i].NextCheck, arrays[i].CheckSchedule = next, source
	}
	return arrays
}

// nextMDCheck finds the next automatic md check: the systemd timer
// mdcheck_start (newer Debian/Ubuntu) or the checkarray cron job (older).
func nextMDCheck(ctx context.Context, now time.Time) (time.Time, string) {
	if hasCmd("systemctl") {
		out, err := runCmd(ctx, "systemctl", "show", "mdcheck_start.timer", "--timestamp=unix", "--property=LoadState,ActiveState,NextElapseUSecRealtime")
		if err != nil { // systemd < 248: no --timestamp
			out, err = runCmd(ctx, "systemctl", "show", "mdcheck_start.timer", "--property=LoadState,ActiveState,NextElapseUSecRealtime")
		}
		if err == nil {
			if t, ok, found := parseTimerShow(out); found {
				if ok {
					return t, "systemd timer mdcheck_start"
				}
				return time.Time{}, "none"
			}
		}
	}
	if b, err := os.ReadFile("/etc/cron.d/mdadm"); err == nil {
		if t, ok := nextCheckarrayCron(string(b), now); ok {
			return t, "cron job checkarray"
		}
	}
	return time.Time{}, "none"
}

// parseTimerShow reads "systemctl show" of the timer: found = the unit
// exists; ok = it is active with a next elapse time.
func parseTimerShow(out string) (next time.Time, ok, found bool) {
	props := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, cut := strings.Cut(strings.TrimSpace(l), "="); cut {
			props[k] = v
		}
	}
	if props["LoadState"] != "loaded" {
		return time.Time{}, false, false
	}
	v := props["NextElapseUSecRealtime"]
	if props["ActiveState"] != "active" || v == "" || v == "n/a" {
		return time.Time{}, false, true
	}
	if sec, err := strconv.ParseInt(strings.TrimPrefix(v, "@"), 10, 64); err == nil && strings.HasPrefix(v, "@") {
		return time.Unix(sec, 0), true, true
	}
	if t, err := time.ParseInLocation("Mon 2006-01-02 15:04:05 MST", v, time.Local); err == nil {
		return t, true, true
	}
	return time.Time{}, false, true
}

// nextCheckarrayCron computes the next run of the Debian checkarray cron
// line ("57 0 * * 0 root if [ -x /usr/share/mdadm/checkarray ] && [ $(date
// +\%d) -le 7 ]; then ..."): minute, hour and weekday from the line; "-le
// 7" restricts it to the first such weekday of the month.
func nextCheckarrayCron(cron string, now time.Time) (time.Time, bool) {
	for _, l := range strings.Split(cron, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || !strings.Contains(l, "checkarray") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		min, e1 := strconv.Atoi(f[0])
		hour, e2 := strconv.Atoi(f[1])
		wd, e3 := strconv.Atoi(f[4])
		if e1 != nil || e2 != nil || e3 != nil || wd < 0 || wd > 7 {
			continue
		}
		firstWeek := strings.Contains(l, "-le 7")
		d := time.Date(now.Year(), now.Month(), now.Day(), hour, min, 0, 0, now.Location())
		for i := 0; i < 400; i++ {
			c := d.AddDate(0, 0, i)
			if int(c.Weekday()) == wd%7 && c.After(now) && (!firstWeek || c.Day() <= 7) {
				return c, true
			}
		}
	}
	return time.Time{}, false
}
