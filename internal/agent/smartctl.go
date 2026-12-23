package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os/exec"
	"strconv"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// smartctl JSON output (smartmontools >= 7.0), only the fields we use.
type smartctlScan struct {
	Devices []struct {
		Name     string `json:"name"`
		InfoName string `json:"info_name"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"devices"`
	Smartctl smartctlMeta `json:"smartctl"`
}

type smartctlMeta struct {
	Version    []int `json:"version"`
	ExitStatus int   `json:"exit_status"`
	Messages   []struct {
		String   string `json:"string"`
		Severity string `json:"severity"`
	} `json:"messages"`
}

type smartctlInfo struct {
	Smartctl smartctlMeta `json:"smartctl"`
	Device   struct {
		Name     string `json:"name"`
		InfoName string `json:"info_name"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	ModelName       string `json:"model_name"`
	ModelFamily     string `json:"model_family"`
	ScsiVendor      string `json:"scsi_vendor"`
	ScsiProduct     string `json:"scsi_product"`
	SerialNumber    string `json:"serial_number"`
	FirmwareVersion string `json:"firmware_version"`
	UserCapacity    struct {
		Bytes uint64 `json:"bytes"`
	} `json:"user_capacity"`
	NVMeTotalCapacity uint64 `json:"nvme_total_capacity"`
	RotationRate      *int   `json:"rotation_rate"`
	SmartSupport      struct {
		Available bool `json:"available"`
		Enabled   bool `json:"enabled"`
	} `json:"smart_support"`
	SmartStatus *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current int `json:"current"`
	} `json:"temperature"`
	PowerOnTime *struct {
		Hours int64 `json:"hours"`
	} `json:"power_on_time"`
	PowerCycleCount *int64 `json:"power_cycle_count"`
	ATAAttributes   *struct {
		Table []struct {
			ID         int    `json:"id"`
			Name       string `json:"name"`
			Value      int    `json:"value"`
			Worst      int    `json:"worst"`
			Thresh     int    `json:"thresh"`
			WhenFailed string `json:"when_failed"`
			Raw        struct {
				Value  int64  `json:"value"`
				String string `json:"string"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	NVMeLog *struct {
		CriticalWarning  int       `json:"critical_warning"`
		Temperature      int       `json:"temperature"`
		AvailableSpare   int       `json:"available_spare"`
		SpareThreshold   int       `json:"available_spare_threshold"`
		PercentageUsed   int       `json:"percentage_used"`
		DataUnitsWritten nvmeCount `json:"data_units_written"`
		PowerCycles      nvmeCount `json:"power_cycles"`
		PowerOnHours     nvmeCount `json:"power_on_hours"`
		UnsafeShutdowns  nvmeCount `json:"unsafe_shutdowns"`
		MediaErrors      nvmeCount `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
	SCSIGrownDefects *int64 `json:"scsi_grown_defect_list"`
	// ATA device statistics (-l devstat), page 7: "Percentage Used Endurance Indicator".
	ATADeviceStatistics *struct {
		Pages []struct {
			Table []struct {
				Name  string `json:"name"`
				Value *int64 `json:"value"`
			} `json:"table"`
		} `json:"pages"`
	} `json:"ata_device_statistics"`
	SCSIEnduranceUsed *int `json:"scsi_percentage_used_endurance_indicator"`
}

// ataWearAttrs are vendor attributes whose normalised value is the remaining
// life in percent (100 = new): SSD_Life_Left, Media_Wearout_Indicator,
// Wear_Leveling_Count (Samsung 177, Samsung OEM/Micron 173),
// Percent_Lifetime_Remain, Remaining_Lifetime_Perc.
var ataWearAttrs = map[int]bool{231: true, 233: true, 177: true, 173: true, 202: true, 169: true}

// ataSpareAttrs are vendor attributes whose normalised value is the remaining
// reserve (spare) blocks in percent, in order of preference:
// Available_Reservd_Space (232), Available Reserved Space (Intel 170),
// Unused_Rsvd_Blk_Cnt_Tot (Samsung 180).
var ataSpareAttrs = []int{232, 170, 180}

// ssdSpare returns the remaining reserve blocks of a SATA SSD and the
// vendor's threshold (nil if the vendor sets none).
func (in *smartctlInfo) ssdSpare() (spare, threshold *int) {
	if in.ATAAttributes == nil {
		return nil, nil
	}
	for _, id := range ataSpareAttrs {
		for _, at := range in.ATAAttributes.Table {
			if at.ID != id || at.Value <= 0 || at.Value > 100 {
				continue
			}
			v := at.Value
			spare = &v
			if at.Thresh > 0 && at.Thresh < 100 {
				t := at.Thresh
				threshold = &t
			}
			return spare, threshold
		}
	}
	return nil, nil
}

// ssdPercentUsed returns the used endurance of a SATA/SAS SSD: the
// standardised indicator if reported, otherwise the worst vendor attribute.
func (in *smartctlInfo) ssdPercentUsed() *int {
	if in.SCSIEnduranceUsed != nil {
		v := *in.SCSIEnduranceUsed
		return &v
	}
	if ds := in.ATADeviceStatistics; ds != nil {
		for _, p := range ds.Pages {
			for _, e := range p.Table {
				if e.Value != nil && strings.EqualFold(e.Name, "Percentage Used Endurance Indicator") {
					v := int(*e.Value)
					return &v
				}
			}
		}
	}
	if in.ATAAttributes == nil {
		return nil
	}
	used := -1
	for _, at := range in.ATAAttributes.Table {
		if ataWearAttrs[at.ID] && at.Value > 0 && at.Value <= 100 && 100-at.Value > used {
			used = 100 - at.Value
		}
	}
	if used < 0 {
		return nil
	}
	return &used
}

// smartctlVersion formats the version array.
func (m smartctlMeta) version() string {
	var parts []string
	for _, v := range m.Version {
		parts = append(parts, strconv.Itoa(v))
	}
	return strings.Join(parts, ".")
}

// runSmartctl executes smartctl with JSON output. smartctl uses its exit
// code as a bit mask; output is valid unless bits 0 or 1 are set.
func runSmartctl(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, append([]string{"-j"}, args...)...)
	hideWindow(cmd)
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ee.ExitCode()&0x3 != 0 && len(out) == 0 {
			return nil, fmt.Errorf("smartctl %s: exit status %d", strings.Join(args, " "), ee.ExitCode())
		}
		return out, nil
	}
	return out, err
}

// SmartctlDisks scans and reads all disks smartctl can see.
func SmartctlDisks(ctx context.Context, bin string) (disks []protocol.Disk, version string, warnings []string, err error) {
	out, err := runSmartctl(ctx, bin, "--scan-open")
	if err != nil {
		return nil, "", nil, err
	}
	var scan smartctlScan
	if err := json.Unmarshal(out, &scan); err != nil {
		return nil, "", nil, fmt.Errorf("parse smartctl scan: %w", err)
	}
	version = "smartctl " + scan.Smartctl.version()
	seen := map[string]bool{}
	for _, d := range scan.Devices {
		args := []string{"-a"}
		if !strings.HasPrefix(d.Type, "nvme") {
			// Device statistics hold the standardised SSD endurance indicator.
			args = append(args, "-l", "devstat")
		}
		if d.Type != "" {
			args = append(args, "-d", d.Type)
		}
		args = append(args, d.Name)
		out, err := runSmartctl(ctx, bin, args...)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", d.Name, err))
			continue
		}
		disk, problems, err := parseSmartctl(out)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", d.Name, err))
			continue
		}
		for _, p := range problems {
			warnings = append(warnings, fmt.Sprintf("%s: %s", d.Name, p))
		}
		if disk.Device == "" {
			disk.Device = d.Name
		}
		// The same disk can show up twice (e.g. via different drivers).
		key := disk.Serial
		if key == "" {
			key = disk.Device
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if strings.Contains(strings.ToLower(d.InfoName), "usb") || strings.HasPrefix(d.Type, "usb") || strings.HasPrefix(d.Type, "snt") {
			disk.External = true
			disk.Bus = "USB"
		}
		disks = append(disks, disk)
	}
	return disks, version, warnings, nil
}

// nvmeCount is a counter of the NVMe health log. The counters are 128 bits
// wide and smartctl prints them as JSON numbers. A value beyond 64 bits is
// no real count (an SK hynix SSD reported 0xDEAD in the upper bits of its
// media errors): the lower 64 bits are kept and invalid is set.
type nvmeCount struct {
	v       int64
	invalid bool
}

func (c *nvmeCount) UnmarshalJSON(b []byte) error {
	n, ok := new(big.Int).SetString(string(b), 10)
	if !ok || n.Sign() < 0 {
		return nil // null or no integer: no value
	}
	low := new(big.Int).And(n, new(big.Int).SetUint64(math.MaxUint64)).Uint64()
	c.invalid = n.BitLen() > 64 || low > math.MaxInt64
	c.v = int64(min(low, math.MaxInt64))
	return nil
}

// ParseSmartctl converts "smartctl -a -j" output.
func ParseSmartctl(out []byte) (protocol.Disk, error) {
	d, _, err := parseSmartctl(out)
	return d, err
}

// parseSmartctl is ParseSmartctl that also returns the problems worth a
// collector warning (shown centrally, unlike the disk's messages): a value
// left out because it could not be read, and smartctl messages of severity
// "error" (part of the query failed). Informational notes stay messages.
func parseSmartctl(out []byte) (protocol.Disk, []string, error) {
	var in smartctlInfo
	// A value of the wrong type only loses that field (encoding/json fills
	// the rest), so the disk is kept with a note instead of being dropped.
	var typeErr *json.UnmarshalTypeError
	err := json.Unmarshal(out, &in)
	if err != nil && !errors.As(err, &typeErr) {
		return protocol.Disk{}, nil, err
	}
	var problems []string
	d := protocol.Disk{
		Device:         in.Device.Name,
		Model:          strings.TrimSpace(in.ModelName),
		Serial:         strings.TrimSpace(in.SerialNumber),
		Firmware:       strings.TrimSpace(in.FirmwareVersion),
		Protocol:       in.Device.Protocol,
		SizeBytes:      in.UserCapacity.Bytes,
		SmartSupported: in.SmartSupport.Available,
		SmartEnabled:   in.SmartSupport.Enabled,
	}
	if typeErr != nil {
		d.Messages = append(d.Messages, fmt.Sprintf("smartctl reported an unreadable value for %s; it is left out.", typeErr.Field))
		problems = append(problems, fmt.Sprintf("unreadable value for %s left out: %v", typeErr.Field, typeErr))
	}
	if d.Model == "" {
		d.Model = strings.TrimSpace(in.ScsiVendor + " " + in.ScsiProduct)
	}
	if d.SizeBytes == 0 {
		d.SizeBytes = in.NVMeTotalCapacity
	}
	if in.SmartStatus != nil {
		p := in.SmartStatus.Passed
		d.HealthPassed = &p
	}
	if in.Temperature != nil && in.Temperature.Current > 0 {
		t := in.Temperature.Current
		d.Temperature = &t
	}
	if in.PowerOnTime != nil {
		h := in.PowerOnTime.Hours
		d.PowerOnHours = &h
	}
	d.PowerCycles = in.PowerCycleCount
	switch {
	case in.Device.Protocol == "NVMe" || in.NVMeLog != nil:
		d.Protocol = "NVMe"
		d.MediaType = "SSD"
		d.Bus = "NVMe"
		// NVMe always supports the health log.
		d.SmartSupported, d.SmartEnabled = true, true
	case in.RotationRate != nil && *in.RotationRate == 0:
		d.MediaType = "SSD"
	case in.RotationRate != nil && *in.RotationRate > 0:
		d.MediaType = "HDD"
	}
	if d.Protocol == "ATA" && d.Bus == "" {
		d.Bus = "SATA"
	}
	if l := in.NVMeLog; l != nil {
		cw, sp, th, pu := l.CriticalWarning, l.AvailableSpare, l.SpareThreshold, l.PercentageUsed
		d.CriticalWarning, d.AvailableSpare, d.SpareThreshold, d.PercentUsed = &cw, &sp, &th, &pu
		me, us := l.MediaErrors.v, l.UnsafeShutdowns.v
		d.MediaErrors, d.UnsafeShutdowns = &me, &us
		if d.PowerOnHours == nil {
			h := l.PowerOnHours.v
			d.PowerOnHours = &h
		}
		if d.PowerCycles == nil {
			pc := l.PowerCycles.v
			d.PowerCycles = &pc
		}
		for _, c := range []struct {
			n     nvmeCount
			label string
		}{{l.MediaErrors, "media error count"}, {l.UnsafeShutdowns, "unsafe shutdown count"}, {l.PowerOnHours, "power-on hours"},
			{l.PowerCycles, "power cycle count"}, {l.DataUnitsWritten, "amount of data written"}} {
			if c.n.invalid {
				d.Messages = append(d.Messages, "The drive reports an invalid "+c.label+" (bits beyond 64 set); only the lower 64 bits are used.")
			}
		}
		if d.Temperature == nil && l.Temperature > 0 {
			t := l.Temperature
			d.Temperature = &t
		}
		// One data unit is 1000 * 512 bytes.
		tb := float64(l.DataUnitsWritten.v) * 512000 / 1e12
		d.DataWrittenTB = &tb
	}
	if a := in.ATAAttributes; a != nil {
		for _, at := range a.Table {
			raw := at.Raw.Value
			attr := protocol.SmartAttribute{ID: at.ID, Name: at.Name, Value: at.Value, Worst: at.Worst, Threshold: at.Thresh, Raw: at.Raw.String}
			switch at.WhenFailed {
			case "now", "past":
				attr.Failing = at.WhenFailed
			}
			d.Attributes = append(d.Attributes, attr)
			v := raw
			switch at.ID {
			case 3: // Spin_Up_Time
				// Old HDDs do not report their rotation rate (WD Green);
				// SSDs lack this attribute or report 0.
				if d.MediaType == "" && v > 0 {
					d.MediaType = "HDD"
				}
			case 5:
				d.Reallocated = &v
			case 197:
				d.Pending = &v
			case 198:
				d.Uncorrectable = &v
			case 199:
				d.CRCErrors = &v
			case 187:
				d.ReportedUncorrect = &v
			case 188:
				// Seagate packs three 16-bit counters into the raw value
				// (smartctl shows them as "A B C" with -v 188,raw16); the
				// lowest word is the total number of command timeouts.
				if v > 0xffff {
					v &= 0xffff
				}
				d.CommandTimeout = &v
			case 10:
				d.SpinRetry = &v
			case 174: // Unexpect_Power_Loss_Ct
				d.UnsafeShutdowns = &v
			case 192: // Power-Off_Retract_Count / unsafe shutdown count
				if d.UnsafeShutdowns == nil {
					d.UnsafeShutdowns = &v
				}
			case 194, 190:
				// Temperature raw values pack min/max into the upper bytes.
				if d.Temperature == nil {
					t := int(raw & 0xff)
					if t > 0 && t < 120 {
						d.Temperature = &t
					}
				}
			}
		}
	}
	if d.MediaType == "SSD" && d.PercentUsed == nil {
		d.PercentUsed = in.ssdPercentUsed()
	}
	if d.MediaType == "SSD" && d.AvailableSpare == nil {
		d.AvailableSpare, d.SpareThreshold = in.ssdSpare()
	}
	if in.SCSIGrownDefects != nil && d.Reallocated == nil {
		d.Reallocated = in.SCSIGrownDefects
	}
	for _, m := range in.Smartctl.Messages {
		if m.Severity == "error" || m.Severity == "warning" {
			d.Messages = append(d.Messages, m.String)
		}
		if m.Severity == "error" {
			problems = append(problems, "smartctl: "+m.String)
		}
	}
	return d, problems, nil
}
