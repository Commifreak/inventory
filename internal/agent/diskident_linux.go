package agent

import (
	"bufio"
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/commifreak/inventory/internal/protocol"
)

func bootID() string {
	return strings.ReplaceAll(readTrim("/proc/sys/kernel/random/boot_id"), "-", "")
}

func clock(id int32) time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(id, &ts) != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}

// readDisks returns what the disk names of this system mean right now.
func readDisks(ctx context.Context) (*DiskSighting, bool) {
	boot := bootID()
	if boot == "" {
		return nil, false
	}
	r := diskReading{At: time.Now(), From: clock(unix.CLOCK_MONOTONIC)}
	blk := lsblk(ctx)
	ports := diskPorts("/sys")
	r.To = clock(unix.CLOCK_MONOTONIC)
	if len(blk) == 0 || ctx.Err() != nil {
		return nil, false
	}
	s := linuxSighting(blk, ports, haosDisk(addonSysBlock, addonDevDir))
	s.Boot, s.First, s.Last = boot, r, r
	return &s, true
}

// diskPort is where a disk is attached: libata port and SCSI host, or the
// NVMe controllers.
type diskPort struct {
	ata, host string
	ctrl      []string
}

var scsiHostRe = regexp.MustCompile(`/(?:(ata\d+)/(?:link[^/]*/)?)?host(\d+)/`)

var nvmeCtrlRe = regexp.MustCompile(`^nvme\d+$`)

// diskPorts returns the ports of all disks.
func diskPorts(sys string) map[string]diskPort {
	m := map[string]diskPort{}
	devs, _ := filepath.Glob(filepath.Join(sys, "block", "*", "device"))
	for _, d := range devs {
		p, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		name := filepath.Base(filepath.Dir(d))
		if sm := scsiHostRe.FindStringSubmatch(p + "/"); sm != nil {
			m[name] = diskPort{ata: sm[1], host: sm[2]}
		} else if strings.HasPrefix(name, "nvme") {
			// The controller, or with multipath the subsystem with links to
			// its controllers: nvme0n1 need not belong to nvme0.
			var ctrl []string
			if c := filepath.Base(p); nvmeCtrlRe.MatchString(c) {
				ctrl = []string{c}
			} else {
				links, _ := filepath.Glob(filepath.Join(p, "nvme*"))
				for _, l := range links {
					if c := filepath.Base(l); nvmeCtrlRe.MatchString(c) {
						ctrl = append(ctrl, c)
					}
				}
			}
			m[name] = diskPort{ctrl: ctrl}
		}
	}
	return m
}

// linuxSighting builds the maps of a sighting; haos is the system disk of
// Home Assistant OS, whose mounts the add-on does not see.
func linuxSighting(blk []lsblkDev, at map[string]diskPort, haos string) DiskSighting {
	s := DiskSighting{Disks: map[string]KnownDisk{}, Ports: map[string]string{}, Layers: map[string]string{}}
	system := map[string]bool{haos: true}
	parents := map[string][]string{}
	walkBlk(blk, func(n, disk lsblkDev, _ bool) {
		if n.Mountpoint == "/" {
			system[disk.Name] = true
		}
		if n.Name != disk.Name && physicalDisk(n.Name) == "" && !slices.Contains(parents[n.Name], disk.Name) {
			parents[n.Name] = append(parents[n.Name], disk.Name)
		}
	})
	ports := map[string][]string{}
	for _, d := range blk {
		name := physicalDisk(d.Name)
		if name == "" {
			continue
		}
		bus := strings.ToUpper(d.Tran)
		if bus == "NVME" {
			bus = "NVMe"
		}
		h, serial := at[d.Name], strings.TrimSpace(d.Serial)
		if strings.HasPrefix(name, "nvme") && !slices.Equal(h.ctrl, []string{name}) {
			continue
		}
		s.Disks[name] = KnownDisk{Name: diskName(strings.TrimSpace(d.Model), system[d.Name], bus, nil, serial),
			External: d.Tran == "usb" && !system[d.Name], Host: h.host, ID: serial}
		if h.ata != "" {
			ports[h.ata] = append(ports[h.ata], name)
		}
	}
	for port, disks := range ports {
		if len(disks) == 1 { // several disks behind a port multiplier: unclear
			s.Ports[port] = disks[0]
		}
	}
	for layer, disks := range parents {
		if name := physicalDisk(disks[0]); len(disks) == 1 && name != "" {
			s.Layers[layer] = name
		}
	}
	return s
}

// mergeSighting extends a sighting by a later reading with the same result.
func mergeSighting(old, s DiskSighting) (DiskSighting, bool) {
	if !old.same(s) || s.Last.From < old.Last.From {
		return old, false
	}
	old.Last = s.Last
	return old, true
}

var physicalDiskRe = regexp.MustCompile(`^(?:(sd[a-z]+)\d*|(nvme\d+)(?:n\d+(?:p\d+)?)?|(mmcblk\d+)(?:p\d+)?)$`)

// physicalDisk returns the disk of a disk or partition name ("sdb1" → "sdb",
// "nvme0n1p2" → "nvme0"), "" for other devices.
func physicalDisk(dev string) string {
	if m := physicalDiskRe.FindStringSubmatch(dev); m != nil {
		return m[1] + m[2] + m[3]
	}
	return ""
}

// attachRe matches the kernel lines about a disk getting its name.
// discoverRe matches those about a new SCSI disk that has no name yet: its
// first errors can come before the line with the name.
var (
	attachRe   = regexp.MustCompile(`^sd (\d+):\d+:\d+:\d+: \[(sd[a-z]+)\] (?:Attached SCSI|.*logical blocks)|^nvme (nvme\d+): (?:pci function|new ctrl)|^(mmcblk\d+): mmc\d+:`)
	discoverRe = regexp.MustCompile(`^scsi \d+:\d+:\d+:\d+: (?:Direct-Access|RBC)`)
)

type diskAttach struct {
	rec  kmsg
	disk string // "" = any SCSI disk
	host string
}

// diskIdent assigns kernel messages to disks.
type diskIdent struct {
	sightings []DiskSighting
	attached  []diskAttach
	since     time.Time // the journal was read since then
	oldest    kmsg      // oldest line still in the journal
	// ring is the oldest line of the kernel's ring buffer if the journal has
	// nothing of the current boot, so that its lines come from there.
	ring *kmsg
}

// newDiskIdent uses the lines of the journal, or of dmesg if the journal has
// none of the current boot.
func newDiskIdent(st *State, journal, dmesg []kmsg, since time.Time, oldest kmsg) *diskIdent {
	id := &diskIdent{sightings: st.Disks, since: since, oldest: oldest}
	boot := bootID()
	recs := journal
	if len(dmesg) > 0 && !slices.ContainsFunc(journal, func(r kmsg) bool { return r.boot != "" && r.boot == boot }) {
		recs, id.ring = append(slices.Clone(journal), dmesg...), &dmesg[0]
	}
	for _, r := range recs {
		if m := attachRe.FindStringSubmatch(r.msg); m != nil {
			id.attached = append(id.attached, diskAttach{r, m[2] + m[3] + m[4], m[1]})
		} else if discoverRe.MatchString(r.msg) {
			id.attached = append(id.attached, diskAttach{rec: r})
		}
	}
	return id
}

// clockMargin is how far the kernel's log clock can be off from the clock of
// the sightings; journald stamps lines with the same clock.
func clockMargin(r kmsg) time.Duration {
	if r.src == "journal" {
		return 0
	}
	return 2*time.Second + r.mono/10000
}

// unchanged reports whether no disk got the name (or appeared at the SCSI
// host, if given) between the reading and the message.
func (id *diskIdent) unchanged(s DiskSighting, r diskReading, rec kmsg, disk, host string) bool {
	from, to := min(rec.mono, r.From), max(rec.mono, r.To)
	if r.From < rec.mono { // lines since the reading: all still there?
		if id.ring != nil && id.ring.boot == s.Boot {
			if id.ring.mono > r.From {
				return false
			}
		} else if r.At.Before(id.since) || (id.oldest.boot == s.Boot && id.oldest.mono > r.From) {
			return false
		}
	}
	for _, a := range id.attached {
		concerns := a.disk == disk || (host != "" && a.host == host) || (a.disk == "" && strings.HasPrefix(disk, "sd"))
		if a.rec.boot != rec.boot || !concerns {
			continue
		}
		if m := max(clockMargin(a.rec), clockMargin(rec)); a.rec.mono >= from-m && a.rec.mono <= to+m {
			return false
		}
	}
	return true
}

// find returns the disk a name meant when the message was logged.
func (id *diskIdent) find(dev string, rec kmsg) (KnownDisk, bool) {
	disk := physicalDisk(dev)
	if disk == "" || rec.boot == "" {
		return KnownDisk{}, false
	}
	for _, s := range slices.Backward(id.sightings) { // the latest has the most details
		k, ok := s.Disks[disk]
		if s.Boot == rec.boot && ok && (id.unchanged(s, s.First, rec, disk, "") || id.unchanged(s, s.Last, rec, disk, "")) {
			return k, true
		}
	}
	return KnownDisk{}, false
}

// port returns the disk at a libata port when the message was logged.
func (id *diskIdent) port(port string, rec kmsg) (string, bool) {
	for _, s := range slices.Backward(id.sightings) { // the latest has the most details
		disk, ok := s.Ports[port]
		if s.Boot != rec.boot || rec.boot == "" || !ok {
			continue
		}
		host := s.Disks[disk].Host
		if id.unchanged(s, s.First, rec, disk, host) || id.unchanged(s, s.Last, rec, disk, host) {
			return disk, true
		}
	}
	return "", false
}

// layer returns the disk below a device mapper or md device. The kernel does
// not log when these get their names, so it must have been the same disk
// right before and after the message.
func (id *diskIdent) layer(dev string, rec kmsg) (string, bool) {
	var before, after *DiskSighting
	var tb, ta time.Duration
	for i, s := range id.sightings {
		if s.Boot != rec.boot || rec.boot == "" {
			continue
		}
		for _, r := range []diskReading{s.First, s.Last} {
			if r.To <= rec.mono && (before == nil || r.To > tb) {
				before, tb = &id.sightings[i], r.To
			}
			if r.From >= rec.mono && (after == nil || r.From < ta) {
				after, ta = &id.sightings[i], r.From
			}
		}
	}
	if before == nil || after == nil || before.Layers[dev] == "" || before.Layers[dev] != after.Layers[dev] {
		return "", false
	}
	return before.Layers[dev], true
}

// name sets the disk of an event logged by the lines from first to last.
func (id *diskIdent) name(e *protocol.CriticalEvent, first, last kmsg) {
	dev := e.Device
	if physicalDisk(dev) == "" && !strings.HasPrefix(dev, "ata") {
		// dm-0, md0, mmc0, …: not a name of a disk.
		a, ok1 := id.layer(dev, first)
		b, ok2 := id.layer(dev, last)
		if ok1 && ok2 && a == b {
			if k, ok := id.both(a, first, last); ok {
				setEventDisk(e, dev+" on "+a, &k)
			}
		}
		return
	}
	if k, ok := id.both(dev, first, last); ok {
		setEventDisk(e, dev, &k)
		return
	}
	setEventDisk(e, dev, nil)
}

func (id *diskIdent) both(dev string, first, last kmsg) (KnownDisk, bool) {
	a, ok1 := id.find(dev, first)
	b, ok2 := id.find(dev, last)
	return a, ok1 && ok2 && a == b
}

// oldestJournalLine returns the oldest entry of the journal.
func oldestJournalLine(ctx context.Context) kmsg {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "-q", "--no-pager", "-o", "json", "--output-fields=PRIORITY")
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return kmsg{}
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	cancel()
	_ = cmd.Wait()
	if recs := journalRecords([]string{strings.TrimSpace(line)}); len(recs) == 1 {
		return recs[0]
	}
	return kmsg{}
}
