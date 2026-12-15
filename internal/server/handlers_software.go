package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// ---------------------------------------------------------------------------
// software across devices
// ---------------------------------------------------------------------------

// softwareProgram is a program name with the versions installed on the
// visible devices.
type softwareProgram struct {
	Name       string
	Publishers []string
	Versions   []softwareVersion // newest first
	Devices    int               // distinct devices
}

type softwareVersion struct {
	Version string
	Devices []softwareDevice
}

type softwareDevice struct {
	ID, Name string
	Scope    string // "" = machine, else the user
}

// handleSoftwarePage lists the installed programs of all visible devices,
// grouped by name and version; q filters by name or publisher.
func (w *webUI) handleSoftwarePage(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devices, _ := w.s.visibleDevices(ctx)
	area, _ := strconv.ParseInt(r.URL.Query().Get("area"), 10, 64)
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	snaps, _ := w.s.store.AllSnapshots(ctx, protocol.CollectSoftware)
	programs := softwareIndex(devices, snaps, area, q)
	reporting := 0
	for _, d := range devices {
		if d.RevokedAt.IsZero() && (area == 0 || d.AreaID == area) && snaps[d.ID][protocol.CollectSoftware] != nil {
			reporting++
		}
	}
	w.render(rw, r, "software", page{Title: "Software", Nav: "software", Data: map[string]any{
		"Programs": programs, "Q": q, "Area": area, "Devices": reporting,
	}})
}

// softwareIndex groups the software of the devices by program and version.
func softwareIndex(devices []store.Device, snaps map[string]map[string]*store.Snapshot, area int64, q string) []softwareProgram {
	ql := strings.ToLower(q)
	type acc struct {
		p          softwareProgram
		publishers map[string]bool
		versions   map[string][]softwareDevice
		devices    map[string]bool
	}
	byName := map[string]*acc{}
	for _, d := range devices {
		if !d.RevokedAt.IsZero() || (area != 0 && d.AreaID != area) {
			continue
		}
		sn := snaps[d.ID][protocol.CollectSoftware]
		if sn == nil || len(sn.Data) == 0 {
			continue
		}
		var sw protocol.SoftwareData
		if json.Unmarshal(sn.Data, &sw) != nil {
			continue
		}
		for _, it := range sw.Items {
			if it.Name == "" || (ql != "" && !strings.Contains(strings.ToLower(it.Name), ql) && !strings.Contains(strings.ToLower(it.Publisher), ql)) {
				continue
			}
			a := byName[it.Name]
			if a == nil {
				a = &acc{p: softwareProgram{Name: it.Name}, publishers: map[string]bool{}, versions: map[string][]softwareDevice{}, devices: map[string]bool{}}
				byName[it.Name] = a
			}
			if it.Publisher != "" {
				a.publishers[it.Publisher] = true
			}
			scope := ""
			if s, ok := strings.CutPrefix(it.Scope, "user:"); ok {
				scope = shortUser(s)
			}
			a.versions[it.Version] = append(a.versions[it.Version], softwareDevice{ID: d.ID, Name: d.Name(), Scope: scope})
			a.devices[d.ID] = true
		}
	}
	out := make([]softwareProgram, 0, len(byName))
	for _, a := range byName {
		p := a.p
		for pub := range a.publishers {
			p.Publishers = append(p.Publishers, pub)
		}
		slices.Sort(p.Publishers)
		for v, devs := range a.versions {
			slices.SortFunc(devs, func(x, y softwareDevice) int {
				return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
			})
			p.Versions = append(p.Versions, softwareVersion{Version: v, Devices: devs})
		}
		slices.SortFunc(p.Versions, func(x, y softwareVersion) int { return -naturalCompare(x.Version, y.Version) })
		p.Devices = len(a.devices)
		out = append(out, p)
	}
	slices.SortFunc(out, func(x, y softwareProgram) int {
		return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
	})
	return out
}

// naturalCompare compares version-like strings, numbers by value
// ("1.10" > "1.9").
func naturalCompare(a, b string) int {
	for a != "" && b != "" {
		ad, bd := unicode.IsDigit(rune(a[0])), unicode.IsDigit(rune(b[0]))
		if ad && bd {
			i, j := 0, 0
			for i < len(a) && unicode.IsDigit(rune(a[i])) {
				i++
			}
			for j < len(b) && unicode.IsDigit(rune(b[j])) {
				j++
			}
			na, nb := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
			if len(na) != len(nb) {
				return cmpInt(len(na), len(nb))
			}
			if c := strings.Compare(na, nb); c != 0 {
				return c
			}
			a, b = a[i:], b[j:]
			continue
		}
		if a[0] != b[0] {
			return cmpInt(int(a[0]), int(b[0]))
		}
		a, b = a[1:], b[1:]
	}
	return cmpInt(len(a), len(b))
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
