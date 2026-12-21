package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMDArrays(t *testing.T) {
	sys := t.TempDir()
	w := func(rel, v string) {
		t.Helper()
		p := filepath.Join(sys, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// md126: RAID1, one member failed, rebuilding.
	w("block/md126/size", "5763977216")
	for k, v := range map[string]string{"level": "raid1", "array_state": "clean", "raid_disks": "2", "degraded": "1",
		"sync_action": "recover", "last_sync_action": "check", "sync_completed": "1441000000 / 5763977216", "mismatch_cnt": "0",
		"dev-sda1/state": "in_sync", "dev-sdb1/state": "faulty", "dev-sda1/errors": "7", "dev-sdb1/errors": "21",
		"dev-sda1/bad_blocks": "5703240832 8\n5703241000 16", "dev-sdb1/bad_blocks": ""} {
		w("block/md126/md/"+k, v)
	}
	// md127: IMSM container (left out).
	w("block/md127/md/level", "container")
	arrays := mdArrays(sys)
	if len(arrays) != 1 {
		t.Fatalf("arrays: %+v", arrays)
	}
	a := arrays[0]
	if a.Name != "md126" || a.Level != "raid1" || a.RaidDisks != 2 || a.Degraded != 1 || a.SizeBytes != 5763977216*512 || !a.Redundant() ||
		a.SyncAction != "recover" || a.SyncPercent == nil || *a.SyncPercent != 25 || a.MismatchCount == nil || *a.MismatchCount != 0 ||
		len(a.Members) != 2 || a.Members[1].Device != "sdb1" || a.Members[1].State != "faulty" ||
		a.Members[0].Errors == nil || *a.Members[0].Errors != 7 || a.Members[0].BadSectors != 24 || len(a.Members[0].BadBlocks) != 2 ||
		a.Members[0].BadBlocks[0].Sector != 5703240832 || a.Members[1].BadSectors != 0 {
		t.Errorf("array: %+v", a)
	}
}

func TestParseMDCheckLog(t *testing.T) {
	out := `2026-08-01T00:00:01+0200 nas kernel: Linux version 7.0.0
2026-10-04T00:57:01+0200 nas kernel: md: data-check of RAID array md126
2026-10-04T07:12:44+0200 nas kernel: md: md126: data-check done.
2026-11-01T00:57:01+0100 nas kernel: md: data-check of RAID array md126
2026-11-01T06:57:02+0100 nas kernel: md: md126: data-check interrupted.`
	start, done, since := parseMDCheckLog(out)
	if since.Format("2006-01-02") != "2026-08-01" || done["md126"].Format("2006-01-02 15:04") != "2026-10-04 07:12" || start["md126"].Format("2006-01-02") != "2026-11-01" {
		t.Errorf("start %v done %v since %v", start, done, since)
	}
}

// Newer systemd (Ubuntu 26.04) writes the offset with a colon.
func TestParseMDCheckLogColonOffset(t *testing.T) {
	out := `2026-08-01T00:00:01+02:00 nas kernel: Linux version 7.0.0
2026-11-01T07:12:44+01:00 nas kernel: md: md126: data-check done.`
	_, done, since := parseMDCheckLog(out)
	if since.IsZero() || done["md126"].Format("2006-01-02 15:04") != "2026-11-01 07:12" {
		t.Errorf("done %v since %v", done, since)
	}
}

// Ubuntu 26.04: no kernel messages, only the mdcheck script's (6-hour
// slices: a large array is paused and continued the next night).
func TestParseMDCheckLogScript(t *testing.T) {
	out := `2026-11-06T14:14:27+01:00 nas kernel: Linux version 7.0.0-48-generic
2026-11-08T04:28:12+01:00 nas mdcheck[1233039]: checking /dev/md126 from 0
2026-11-08T10:31:17+01:00 nas mdcheck[1233039]: pause checking /dev/md126 at 4507360128
2026-11-09T06:06:57+01:00 nas mdcheck[2974306]: checking /dev/md126 from 4507360128
2026-11-09T08:41:00+01:00 nas mdcheck[2974306]: finished checking /dev/md126
2026-12-06T14:58:24+01:00 nas mdcheck[3301976]: Re-enabling array checks for previously finished arrays
2026-12-06T14:58:24+01:00 nas mdcheck[3301978]: checking /dev/md126 from 0
2026-12-06T14:58:24+01:00 nas mdcheck[3301978]: checking /dev/md127 from 0
2026-12-06T15:09:24+01:00 nas mdcheck[3301978]: finished checking /dev/md127
2026-12-06T21:01:30+01:00 nas mdcheck[3301978]: pause checking /dev/md126 at 6504157184
2026-12-07T03:06:05+01:00 nas mdcheck[4088827]: checking /dev/md126 from 6504157184
2026-12-07T05:07:06+01:00 nas mdcheck[4088827]: finished checking /dev/md126`
	start, done, since := parseMDCheckLog(out)
	if since.Format("2006-01-02") != "2026-11-06" {
		t.Errorf("since %v", since)
	}
	if done["md126"].Format("2006-01-02 15:04") != "2026-12-07 05:07" || done["md127"].Format("2006-01-02 15:04") != "2026-12-06 15:09" {
		t.Errorf("done %v", done)
	}
	// The start is that of the check, not of its continuation.
	if start["md126"].Format("2006-01-02 15:04") != "2026-12-06 14:58" || start["md127"].Format("2006-01-02 15:04") != "2026-12-06 14:58" {
		t.Errorf("start %v", start)
	}
}

func TestNextMDCheck(t *testing.T) {
	next, ok, found := parseTimerShow("LoadState=loaded\nActiveState=active\nNextElapseUSecRealtime=@1765069020\n")
	if !found || !ok || next.Unix() != 1765069020 {
		t.Errorf("timer: %v %v %v", next, ok, found)
	}
	if _, ok, found := parseTimerShow("LoadState=loaded\nActiveState=inactive\nNextElapseUSecRealtime=\n"); !found || ok {
		t.Error("inactive timer")
	}
	if _, _, found := parseTimerShow("LoadState=not-found\nActiveState=inactive\n"); found {
		t.Error("missing timer")
	}
	cron := "# comment\n57 0 * * 0 root if [ -x /usr/share/mdadm/checkarray ] && [ $(date +\\%d) -le 7 ]; then /usr/share/mdadm/checkarray --cron --all --idle --quiet; fi\n"
	now := time.Date(2026, 11, 30, 20, 0, 0, 0, time.UTC) // Monday
	got, ok := nextCheckarrayCron(cron, now)
	if !ok || got.Format("2006-01-02 15:04 Mon") != "2026-12-06 00:57 Sun" {
		t.Errorf("cron next: %v", got)
	}
	now = time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC) // after the first Sunday of December
	if got, _ := nextCheckarrayCron(cron, now); got.Format("2006-01-02") != "2027-01-03" {
		t.Errorf("cron next month: %v", got)
	}
}
