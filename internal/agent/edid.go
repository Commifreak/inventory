package agent

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/commifreak/inventory/internal/protocol"
)

// pnpVendors maps the EDID manufacturer (PNP) IDs of common display and
// panel makers to names; others are shown as the 3-letter ID.
var pnpVendors = map[string]string{
	"ACR": "Acer", "AOC": "AOC", "APP": "Apple", "AUO": "AU Optronics", "AUS": "ASUS", "BNQ": "BenQ",
	"BOE": "BOE", "CMN": "Innolux", "CMO": "Chi Mei", "DEL": "Dell", "EIZ": "EIZO", "ENC": "EIZO",
	"FUS": "Fujitsu", "GBT": "Gigabyte", "GSM": "LG Electronics", "HKC": "HKC", "HPN": "HP", "HSD": "HannStar",
	"HWP": "HP", "IVM": "iiyama", "IVO": "InfoVision", "LEN": "Lenovo", "LGD": "LG Display", "MEI": "Panasonic",
	"MSI": "MSI", "NEC": "NEC", "PHL": "Philips", "SAM": "Samsung", "SDC": "Samsung Display", "SEC": "Samsung",
	"SHP": "Sharp", "SNY": "Sony", "TSB": "Toshiba", "VSC": "ViewSonic", "XMI": "Xiaomi",
}

// pnpVendor decodes a compressed PNP manufacturer ID (three 5-bit letters)
// to a name, or the ID itself when unknown; "" when invalid.
func pnpVendor(id uint16) string {
	code := string([]byte{byte(id>>10&31) + 'A' - 1, byte(id>>5&31) + 'A' - 1, byte(id&31) + 'A' - 1})
	if strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return ""
	}
	if n, ok := pnpVendors[code]; ok {
		return n
	}
	return code
}

// parseEDID reads a display's EDID (base block and extensions). Fields it
// cannot read stay empty.
func parseEDID(e []byte) (protocol.Display, error) {
	var d protocol.Display
	if len(e) < 128 || string(e[:8]) != "\x00\xff\xff\xff\xff\xff\xff\x00" {
		return d, fmt.Errorf("no EDID header")
	}
	var sum byte
	for _, b := range e[:128] {
		sum += b
	}
	if sum != 0 {
		return d, fmt.Errorf("EDID checksum mismatch")
	}
	d.Manufacturer = pnpVendor(uint16(e[8])<<8 | uint16(e[9]))
	if y := int(e[17]) + 1990; e[17] > 0 && y < 2100 {
		d.Year = y
		if e[16] >= 1 && e[16] <= 54 {
			d.Week = int(e[16]) // 0xff: the year is the model year
		}
	}
	// EDID 1.4 digital interface (bits 0-3 of the video input byte).
	if e[20]&0x80 != 0 && e[18] == 1 && e[19] >= 4 {
		switch e[20] & 0x0f {
		case 1:
			d.Connection = "DVI"
		case 2, 3:
			d.Connection = "HDMI"
		case 5:
			d.Connection = "DisplayPort"
		}
	}
	var texts []string
	maxV, rangeMax := 0.0, 0
	for i := 0; i < 4; i++ {
		b := e[54+18*i : 72+18*i]
		if b[0] != 0 || b[1] != 0 {
			w, h, hz, wmm, hmm := dtd(b)
			if i == 0 {
				d.Width, d.Height, d.WidthMM, d.HeightMM = w, h, wmm, hmm
			}
			maxV = math.Max(maxV, hz)
			continue
		}
		s := edidText(b[5:18])
		switch b[3] {
		case 0xfc:
			d.Name = s
		case 0xff:
			d.Serial = s
		case 0xfe:
			if s != "" {
				texts = append(texts, s)
			}
		case 0xfd:
			rangeMax = int(b[6])
			if b[4]&0x02 != 0 {
				rangeMax += 255
			}
		}
	}
	// CTA-861 extensions list further detailed timings (e.g. 144 Hz).
	for off := 128; off+128 <= len(e) && off/128 <= int(e[126]); off += 128 {
		x := e[off : off+128]
		if x[0] != 0x02 || x[2] < 4 {
			continue
		}
		for p := int(x[2]); p+18 <= 127; p += 18 {
			if x[p] == 0 && x[p+1] == 0 {
				break
			}
			_, _, hz, _, _ := dtd(x[p : p+18])
			maxV = math.Max(maxV, hz)
		}
	}
	d.MaxRefreshHz = int(math.Round(maxV))
	if d.MaxRefreshHz == 0 {
		d.MaxRefreshHz = rangeMax
	}
	if d.Serial == "" {
		if n := uint32(e[12]) | uint32(e[13])<<8 | uint32(e[14])<<16 | uint32(e[15])<<24; n != 0 && n != 0x01010101 && n != 0xffffffff {
			d.Serial = strconv.FormatUint(uint64(n), 10)
		}
	}
	if placeholderSerial(d.Serial) {
		d.Serial = ""
	}
	if len(texts) > 0 {
		d.Panel = texts[len(texts)-1] // built-in panels: maker text first, panel type last
	}
	// The detailed timing gives the image size in mm; it is more exact than
	// the size in cm, unless it is only an aspect ratio (16 × 9) or missing.
	wcm, hcm := int(e[21]), int(e[22])
	if d.WidthMM < 50 || d.HeightMM < 30 || (wcm > 0 && math.Abs(float64(d.WidthMM-wcm*10)) > 20) {
		d.WidthMM, d.HeightMM = wcm*10, hcm*10
	}
	if d.WidthMM > 0 && d.HeightMM > 0 {
		d.DiagonalInch = nominalInch(math.Hypot(float64(d.WidthMM), float64(d.HeightMM)) / 25.4)
	} else {
		d.WidthMM, d.HeightMM = 0, 0
	}
	return d, nil
}

// nominalSizes are the usual display sizes in inches. Panels report whole
// millimetres, so a 15.6″ panel (344 × 193 mm) computes to 15.53″.
var nominalSizes = []float64{10.1, 11.6, 12.5, 13.3, 13.5, 14, 15, 15.6, 16, 17, 17.3, 18.5, 19, 19.5, 20, 21.5, 22,
	23, 23.6, 23.8, 24, 24.5, 25, 27, 28, 29, 31.5, 32, 34, 37.5, 38, 40, 42, 43, 48, 49, 50, 55, 65, 75}

// nominalInch rounds a computed diagonal to a usual size within 0.15″,
// else to one decimal.
func nominalInch(v float64) float64 {
	for _, n := range nominalSizes {
		if math.Abs(v-n) <= 0.15 {
			return n
		}
	}
	return math.Round(v*10) / 10
}

// placeholderSerial reports serial numbers that are no real ones: all
// zeros but at most one character ("0000000000001", "1").
func placeholderSerial(s string) bool {
	return s != "" && len(strings.Trim(s, "0")) <= 1
}

// dtd decodes an 18-byte detailed timing descriptor.
func dtd(b []byte) (w, h int, hz float64, wmm, hmm int) {
	clock := float64(int(b[0])|int(b[1])<<8) * 10000
	w = int(b[2]) | int(b[4]>>4)<<8
	hblank := int(b[3]) | int(b[4]&0x0f)<<8
	h = int(b[5]) | int(b[7]>>4)<<8
	vblank := int(b[6]) | int(b[7]&0x0f)<<8
	wmm = int(b[12]) | int(b[14]>>4)<<8
	hmm = int(b[13]) | int(b[14]&0x0f)<<8
	if t := (w + hblank) * (h + vblank); t > 0 {
		hz = clock / float64(t)
	}
	return
}

// edidText reads a descriptor string (ends at a newline, padded with spaces).
func edidText(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s))
}

// connectorName turns a Linux DRM connector type ("HDMI-A", "eDP") into
// the connection shown in the UI; builtIn is true for panels.
func connectorName(t string) (name string, builtIn bool) {
	switch {
	case strings.HasPrefix(t, "eDP"), strings.HasPrefix(t, "LVDS"), strings.HasPrefix(t, "DSI"):
		return "internal", true
	case strings.HasPrefix(t, "HDMI"):
		return "HDMI", false
	case strings.HasPrefix(t, "DP"):
		return "DisplayPort", false
	case strings.HasPrefix(t, "DVI"):
		return "DVI", false
	case strings.HasPrefix(t, "VGA"):
		return "VGA", false
	case strings.HasPrefix(t, "Virtual"):
		return "virtual", false
	}
	return t, false
}
