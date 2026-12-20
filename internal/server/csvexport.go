package server

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/commifreak/inventory/internal/protocol"
	"github.com/commifreak/inventory/internal/server/store"
)

// CSV exports open in a spreadsheet by double click: UTF-8 with a byte order
// mark and ";" as separator (what Excel expects in most European locales).

// csvCell keeps spreadsheets from treating a value as a formula.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// csvStart sets the download headers and returns a writer for the rows.
func csvStart(rw http.ResponseWriter, name string) *csv.Writer {
	rw.Header().Set("Content-Type", "text/csv; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="inventory-%s-%s.csv"`, name, time.Now().Format("20060102-1504")))
	_, _ = rw.Write([]byte("\ufeff"))
	cw := csv.NewWriter(rw)
	cw.Comma = ';'
	return cw
}

func csvWrite(cw *csv.Writer, cells []string) {
	for i := range cells {
		cells[i] = csvCell(cells[i])
	}
	_ = cw.Write(cells)
}

var deviceCSVHeader = []string{"Name", "Hostname", "Area", "Operating system", "Version", "Build", "End of support",
	"Manufacturer", "Model", "Serial number", "BIOS", "CPU", "Cores", "Threads", "Memory (GiB)", "Memory slots used",
	"Graphics", "Displays", "System disk", "System disk size (GB)", "System disk status", "System disk wear (%)", "Disks",
	"System volume free (GB)", "Battery health (%)", "IPv4 addresses", "MAC", "Wi-Fi", "Signed-in users", "Last logon",
	"Secure Boot", "Encryption", "TPM", "Smart App Control", "Activation", "Open alerts", "Highest severity", "Agent version", "Last seen", "Enrolled"}

// handleDevicesCSV exports the visible devices (optionally of one area:
// ?area=ID) as a CSV table.
func (w *webUI) handleDevicesCSV(rw http.ResponseWriter, r *http.Request) {
	devices, err := w.s.visibleDevices(r.Context())
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	if area, _ := strconv.ParseInt(r.URL.Query().Get("area"), 10, 64); area != 0 {
		devices = slices.DeleteFunc(devices, func(d store.Device) bool { return d.AreaID != area })
	}
	w.writeDevicesCSV(rw, r, devices)
}

// writeDevicesCSV sends one row per device and audits the export.
func (w *webUI) writeDevicesCSV(rw http.ResponseWriter, r *http.Request, devices []store.Device) {
	ctx := r.Context()
	now := time.Now()
	snaps, _ := w.s.store.AllSnapshots(ctx, protocol.CollectSystem, protocol.CollectSMART)
	alerts, _ := w.s.store.OpenAlerts(ctx)
	areas, _ := w.s.store.ListAreas(ctx)
	areaNames := map[int64]string{}
	for _, a := range areas {
		areaNames[a.ID] = a.Name
	}
	type alertSum struct {
		n   int
		sev string
	}
	byDevice := map[string]alertSum{}
	for _, a := range alerts {
		s := byDevice[a.DeviceID]
		s.n++
		if s.sev != SevCritical {
			s.sev = a.Severity
		}
		byDevice[a.DeviceID] = s
	}
	cw := csvStart(rw, "devices")
	csvWrite(cw, slices.Clone(deviceCSVHeader))
	perArea := map[int64]int{}
	gb := func(v uint64) string {
		if v == 0 {
			return ""
		}
		return strconv.FormatFloat(float64(v)/1e9, 'f', 1, 64)
	}
	for _, d := range devices {
		if !d.RevokedAt.IsZero() {
			continue
		}
		ds := snaps[d.ID]
		row := map[string]string{"Name": d.Name(), "Hostname": d.Hostname, "Area": areaNames[d.AreaID], "Agent version": d.AgentVersion,
			"Last seen": fmtTime(d.LastSeenAt), "Enrolled": fmtTime(d.EnrolledAt), "Operating system": cmpOr(d.OSName, d.OS)}
		if a := byDevice[d.ID]; a.n > 0 {
			row["Open alerts"], row["Highest severity"] = strconv.Itoa(a.n), a.sev
		} else {
			row["Open alerts"] = "0"
		}
		if sys, ok := decodeSnap[protocol.SystemInfo](ds, protocol.CollectSystem); ok {
			o, hw := sys.OS, sys.Hardware
			row["Operating system"] = cmpOr(o.Name, row["Operating system"])
			row["Version"], row["Build"] = o.DisplayVersion, o.Build
			if info, known := w.s.eol.Lookup(o); known {
				switch {
				case !info.EOL.IsZero() && info.EOL.Before(now):
					row["End of support"] = "ended " + fmtDate(info.EOL)
				case !info.EOL.IsZero():
					row["End of support"] = fmtDate(info.EOL)
				case info.IsEOL:
					row["End of support"] = "ended"
				default:
					row["End of support"] = "supported"
				}
			}
			row["Manufacturer"], row["Model"], row["Serial number"] = hw.Manufacturer, hw.Model, hw.SerialNumber
			row["BIOS"] = strings.TrimSpace(hw.BIOSVersion + " " + hw.BIOSDate)
			row["CPU"] = hw.CPU
			if hw.CPUCores > 0 {
				row["Cores"] = strconv.Itoa(hw.CPUCores)
			}
			if hw.CPUThreads > 0 {
				row["Threads"] = strconv.Itoa(hw.CPUThreads)
			}
			if hw.MemoryBytes > 0 {
				row["Memory (GiB)"] = strconv.FormatFloat(float64(hw.MemoryBytes)/(1<<30), 'f', 1, 64)
			}
			if hw.MemorySlots > 0 {
				used := 0
				for _, m := range hw.MemoryModules {
					if m.Installed {
						used++
					}
				}
				row["Memory slots used"] = fmt.Sprintf("%d/%d", used, hw.MemorySlots)
			}
			var gpus, displays []string
			for _, g := range hw.GPUs {
				gpus = append(gpus, g.Name)
			}
			for _, dp := range hw.Displays {
				name := cmpOr(dp.Name, cmpOr(dp.Panel, cmpOr(dp.Manufacturer, "unknown display")))
				if dp.BuiltIn {
					name = strings.TrimSpace("built-in " + name)
				}
				if dp.Serial != "" {
					name += " (" + dp.Serial + ")"
				}
				displays = append(displays, name)
			}
			row["Graphics"], row["Displays"] = strings.Join(gpus, "; "), strings.Join(displays, "; ")
			for _, v := range sys.Volumes {
				if v.System {
					row["System volume free (GB)"] = gb(v.FreeBytes)
				}
			}
			if len(sys.Battery) > 0 && sys.Battery[0].HealthPercent > 0 {
				row["Battery health (%)"] = strconv.FormatFloat(sys.Battery[0].HealthPercent, 'f', 0, 64)
			}
			var ips []string
			for _, n := range sys.Network {
				for _, ip := range n.IPs {
					if !strings.Contains(ip, ":") {
						ips = append(ips, strings.SplitN(ip, "/", 2)[0])
					}
				}
				if row["MAC"] == "" && n.Up && n.MAC != "" {
					row["MAC"] = n.MAC
				}
			}
			row["IPv4 addresses"], row["Wi-Fi"] = strings.Join(ips, "; "), sys.WiFiSSID
			row["Signed-in users"] = strings.Join(sys.Users.CurrentUsers, "; ")
			if len(sys.Users.LastLogons) > 0 {
				l := sys.Users.LastLogons[0]
				row["Last logon"] = l.User + " " + fmtTime(l.Time)
			}
			if a := sys.Security.Activation; a != nil {
				row["Activation"] = a.Status
			}
			row["Smart App Control"] = sys.Security.SmartAppControl
			if sec := w.s.securityRow(d, ds, now); sec != nil {
				for k, c := range map[string]secCell{"Secure Boot": sec.SecureBoot, "Encryption": sec.Encryption, "TPM": sec.TPM} {
					if c.Text != "?" {
						row[k] = c.Text
					}
				}
			}
		}
		if smart, ok := decodeSnap[protocol.SmartData](ds, protocol.CollectSMART); ok {
			n := 0
			for _, dk := range smart.Disks {
				if dk.External {
					continue
				}
				n++
				if dk.System && row["System disk"] == "" {
					row["System disk"], row["System disk size (GB)"], row["System disk status"] = dk.Model, gb(dk.SizeBytes), DiskStatus(dk)
					if dk.PercentUsed != nil {
						row["System disk wear (%)"] = strconv.Itoa(*dk.PercentUsed)
					}
				}
			}
			row["Disks"] = strconv.Itoa(n)
		}
		cells := make([]string, len(deviceCSVHeader))
		for i, h := range deviceCSVHeader {
			cells[i] = row[h]
		}
		csvWrite(cw, cells)
		perArea[d.AreaID]++
	}
	cw.Flush()
	for area, n := range perArea {
		w.s.auditArea(r, area, "devices.export", fmt.Sprintf("CSV of %d device(s)", n))
	}
}

// handleSoftwareCSV exports the software page (same area and search
// filter) as one row per program, version and device.
func (w *webUI) handleSoftwareCSV(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devices, _ := w.s.visibleDevices(ctx)
	area, _ := strconv.ParseInt(r.URL.Query().Get("area"), 10, 64)
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	snaps, _ := w.s.store.AllSnapshots(ctx, protocol.CollectSoftware)
	cw := csvStart(rw, "software")
	csvWrite(cw, []string{"Program", "Version", "Publisher", "Device", "Installed for"})
	perArea := map[int64]int{}
	areaOf := map[string]int64{}
	for _, d := range devices {
		areaOf[d.ID] = d.AreaID
	}
	seen := map[string]bool{}
	for _, p := range softwareIndex(devices, snaps, area, q) {
		for _, v := range p.Versions {
			for _, dv := range v.Devices {
				csvWrite(cw, []string{p.Name, v.Version, strings.Join(p.Publishers, ", "), dv.Name, cmpOr(dv.Scope, "all users")})
				if !seen[dv.ID] {
					seen[dv.ID] = true
					perArea[areaOf[dv.ID]]++
				}
			}
		}
	}
	cw.Flush()
	for a, n := range perArea {
		w.s.auditArea(r, a, "software.export", fmt.Sprintf("software CSV of %d device(s)", n))
	}
}
