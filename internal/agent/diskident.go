package agent

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
)

// System logs name disks by short-lived names: "sdb", \Device\Harddisk1. After
// a restart, a hot swap or replugging the same name can mean another disk. So
// the agent writes down at every check-in which disk is behind which name, and
// an event is assigned to a disk only if the name provably meant that disk at
// the time of the event. Otherwise the event says so and counts as an error
// of a built-in disk: better one alert too many than a missed disk failure.

// KnownDisk is the disk behind a name.
type KnownDisk struct {
	Name     string `json:"name"` // model with details, "" = nothing known
	External bool   `json:"external,omitempty"`
	// Host is the SCSI host number (Linux).
	Host string `json:"host,omitempty"`
	// ID is the serial number, on Windows with model and bus; Letters are the
	// drive letters (Windows).
	ID      string `json:"id,omitempty"`
	Letters string `json:"letters,omitempty"`
	// Ambiguous: two different disks had this name within one boot although
	// that should be impossible (Windows).
	Ambiguous bool `json:"ambiguous,omitempty"`
}

// diskReading is when the names were read: the wall clock time and the time
// since boot before and after reading.
type diskReading struct {
	At   time.Time     `json:"at"`
	From time.Duration `json:"from,omitempty"`
	To   time.Duration `json:"to,omitempty"`
}

// DiskSighting is what the disk names meant at its readings.
type DiskSighting struct {
	Boot  string               `json:"boot"` // identifies the boot, names are never carried over to another one
	First diskReading          `json:"first"`
	Last  diskReading          `json:"last"`
	Disks map[string]KnownDisk `json:"disks"`
	// Ports maps libata ports to their only disk ("ata2" → "sdb").
	Ports map[string]string `json:"ports,omitempty"`
	// Layers maps device mapper and md devices on a single disk to it.
	Layers map[string]string `json:"layers,omitempty"`
}

func (s DiskSighting) same(o DiskSighting) bool {
	return s.Boot == o.Boot && maps.Equal(s.Disks, o.Disks) && maps.Equal(s.Ports, o.Ports) && maps.Equal(s.Layers, o.Layers)
}

const (
	maxDiskSightings  = 60
	diskSightingKeep  = 32 * 24 * time.Hour // events are read up to 31 days back
	diskReadTimeout   = 20 * time.Second
	notIdentifiedNote = " (cannot be identified for certain)"
)

// diskReads limits reading to one at a time: a dying disk can block it.
var diskReads = make(chan struct{}, 1)

// recordDisks adds the current meaning of the disk names to the state.
func (st *State) recordDisks(ctx context.Context) {
	select {
	case diskReads <- struct{}{}:
	default:
		return
	}
	ctx, cancel := context.WithTimeout(ctx, diskReadTimeout)
	defer cancel()
	res := make(chan *DiskSighting, 1)
	go func() {
		defer func() { <-diskReads }()
		s, ok := readDisks(ctx)
		if !ok {
			s = nil
		}
		res <- s
	}()
	select {
	case s := <-res:
		if s != nil {
			st.Disks = addSighting(st.Disks, *s, time.Now())
		}
	case <-ctx.Done():
	}
}

// addSighting appends a sighting, or extends the last one if nothing changed,
// and drops old ones.
func addSighting(list []DiskSighting, s DiskSighting, now time.Time) []DiskSighting {
	var out []DiskSighting
	for _, o := range list {
		if now.Sub(o.Last.At) < diskSightingKeep {
			out = append(out, o)
		}
	}
	if n := len(out); n > 0 {
		if merged, ok := mergeSighting(out[n-1], s); ok {
			out[n-1] = merged
			return out
		}
	}
	out = append(out, s)
	if len(out) > maxDiskSightings {
		out = out[len(out)-maxDiskSightings:]
	}
	return out
}

// setEventDisk names the disk of an event; k is nil if it is not certain.
func setEventDisk(e *protocol.CriticalEvent, name string, k *KnownDisk) {
	if k == nil {
		e.Device = name + notIdentifiedNote
		return
	}
	e.External = k.External
	if e.Device = name; k.Name != "" {
		e.Device += " – " + k.Name
	}
}

// diskName returns "Model (system disk, SATA, serial 1)", "" if nothing is
// known.
func diskName(model string, system bool, bus string, letters []string, serial string) string {
	var info []string
	if system {
		info = append(info, "system disk")
	}
	if bus != "" {
		info = append(info, bus)
	}
	info = append(info, letters...)
	if serial != "" {
		info = append(info, "serial "+serial)
	}
	if len(info) == 0 {
		return model
	}
	if model == "" {
		model = "unknown model"
	}
	return model + " (" + strings.Join(info, ", ") + ")"
}
