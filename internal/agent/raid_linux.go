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
)

// parseMDCheckLog reads the start and end of RAID checks (scrubs) from the
// kernel messages of the journal ("-o short-iso"). since is the oldest line
// (how far back the log reaches).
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
		} else if m := mdCheckStartRe.FindStringSubmatch(f[1]); m != nil {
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
	out, err := runCmd(ctx, "journalctl", "-k", "-q", "--no-pager", "-o", "short-iso", "--since=-120d")
	if err != nil {
		return
	}
	start, done, since := parseMDCheckLog(out)
	for i := range arrays {
		a := &arrays[i]
		a.LastCheck, a.LastCheckStart, a.LogSince = done[a.Name], start[a.Name], since
	}
}

// linuxRAID returns the md arrays with their check history.
func linuxRAID(ctx context.Context) []protocol.RAIDArray {
	if _, err := os.Stat("/proc/mdstat"); err != nil {
		return nil
	}
	arrays := mdArrays("/sys")
	addMDCheckHistory(ctx, arrays)
	return arrays
}
