package agent

import (
	"testing"
)

// edidBlock builds a 128-byte EDID base block for tests.
func edidBlock(pnp string, serial uint32, week, year byte, input byte, wcm, hcm byte, descs [4][]byte, ext byte) []byte {
	e := make([]byte, 128)
	copy(e, "\x00\xff\xff\xff\xff\xff\xff\x00")
	id := uint16(pnp[0]-'A'+1)<<10 | uint16(pnp[1]-'A'+1)<<5 | uint16(pnp[2]-'A'+1)
	e[8], e[9] = byte(id>>8), byte(id)
	e[12], e[13], e[14], e[15] = byte(serial), byte(serial>>8), byte(serial>>16), byte(serial>>24)
	e[16], e[17], e[18], e[19], e[20], e[21], e[22] = week, year, 1, 4, input, wcm, hcm
	for i, d := range descs {
		copy(e[54+18*i:], d)
	}
	e[126] = ext
	var sum byte
	for _, b := range e[:127] {
		sum += b
	}
	e[127] = -sum
	return e
}

// timing builds a detailed timing descriptor.
func timing(clock10k, w, hblank, h, vblank, wmm, hmm int) []byte {
	b := make([]byte, 18)
	b[0], b[1] = byte(clock10k), byte(clock10k>>8)
	b[2], b[3], b[4] = byte(w), byte(hblank), byte(w>>8<<4|hblank>>8)
	b[5], b[6], b[7] = byte(h), byte(vblank), byte(h>>8<<4|vblank>>8)
	b[12], b[13], b[14] = byte(wmm), byte(hmm), byte(wmm>>8<<4|hmm>>8)
	return b
}

func text(tag byte, s string) []byte {
	b := []byte{0, 0, 0, tag, 0, ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}
	copy(b[5:], s+"\n")
	return b
}

func TestParseEDID(t *testing.T) {
	// 27" 4K monitor on DisplayPort: name, serial string, range limits 24–75 Hz.
	rng := []byte{0, 0, 0, 0xfd, 0, 24, 75, 30, 140, 60, 0, 10, 32, 32, 32, 32, 32, 32}
	e := edidBlock("DEL", 0x12345678, 18, 34, 0x80|0x05, 60, 34,
		[4][]byte{timing(53325, 3840, 160, 2160, 62, 597, 336), text(0xfc, "DELL U2723QE"), text(0xff, "7XK2Q93"), rng}, 0)
	d, err := parseEDID(e)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "DELL U2723QE" || d.Manufacturer != "Dell" || d.Serial != "7XK2Q93" || d.Year != 2024 || d.Week != 18 ||
		d.Width != 3840 || d.Height != 2160 || d.MaxRefreshHz != 60 || d.Connection != "DisplayPort" ||
		d.WidthMM != 597 || d.HeightMM != 336 || d.DiagonalInch != 27 {
		t.Errorf("monitor: %+v", d)
	}

	// 24" with a 144 Hz timing in the CTA-861 extension and a numeric serial.
	base := edidBlock("GSM", 98765, 40, 31, 0x80|0x02, 53, 30,
		[4][]byte{timing(14850, 1920, 280, 1080, 45, 527, 296), text(0xfc, "LG ULTRAGEAR"), make([]byte, 18), make([]byte, 18)}, 1)
	ext := make([]byte, 128)
	ext[0], ext[1], ext[2] = 0x02, 3, 4
	copy(ext[4:], timing(32508, 1920, 80, 1080, 1157-1080, 0, 0))  // 2000 × 1157 total → ~140.5 Hz
	copy(ext[22:], timing(35356, 1920, 80, 1080, 1228-1080, 0, 0)) // 2000 × 1228 → ~144 Hz
	var sum byte
	for _, b := range ext[:127] {
		sum += b
	}
	ext[127] = -sum
	d, err = parseEDID(append(base, ext...))
	if err != nil || d.MaxRefreshHz != 144 || d.Serial != "98765" || d.Manufacturer != "LG Electronics" || d.Connection != "HDMI" || d.DiagonalInch != 23.8 {
		t.Errorf("gaming monitor: %+v %v", d, err)
	}

	// Notebook panel: no name, maker and panel type as text, unknown PNP ID.
	d, err = parseEDID(edidBlock("BOE", 0, 7, 32, 0x80, 31, 17,
		[4][]byte{timing(13850, 1920, 160, 1080, 31, 309, 174), text(0xfe, "BOE CQ"), text(0xfe, "NV140FHM-N4V"), make([]byte, 18)}, 0))
	if err != nil || d.Name != "" || d.Manufacturer != "BOE" || d.Panel != "NV140FHM-N4V" || d.Serial != "" || d.DiagonalInch != 14 || d.MaxRefreshHz != 60 {
		t.Errorf("panel: %+v %v", d, err)
	}

	// Whole millimetres: 344 × 193 mm computes to 15.53″, a 15.6″ panel;
	// 309 × 173 mm to 13.9″, a 14″ panel. Placeholder serials are dropped.
	for _, c := range []struct {
		wmm, hmm int
		serial   string
		inch     float64
	}{{344, 193, "0000000000001", 15.6}, {309, 173, "000000", 14}, {420, 236, "AB12", 19.0}} {
		d, _ = parseEDID(edidBlock("XYZ", 0, 1, 30, 0x80, byte(c.wmm/10), byte(c.hmm/10),
			[4][]byte{timing(13850, 1920, 160, 1080, 31, c.wmm, c.hmm), text(0xff, c.serial), nil, nil}, 0))
		want := c.serial
		if placeholderSerial(want) {
			want = ""
		}
		if d.DiagonalInch != c.inch || d.Serial != want {
			t.Errorf("%d × %d mm, serial %q: %v″, %q", c.wmm, c.hmm, c.serial, d.DiagonalInch, d.Serial)
		}
	}

	// Projector: image size only as aspect ratio → no size.
	d, _ = parseEDID(edidBlock("XYZ", 0, 0xff, 30, 0x80, 0, 0, [4][]byte{timing(14850, 1920, 280, 1080, 45, 16, 9), nil, nil, nil}, 0))
	if d.DiagonalInch != 0 || d.WidthMM != 0 || d.Manufacturer != "XYZ" || d.Year != 2020 || d.Week != 0 {
		t.Errorf("projector: %+v", d)
	}

	bad := append([]byte{}, e...)
	bad[20] ^= 1
	if _, err := parseEDID(bad); err == nil {
		t.Error("checksum not checked")
	}
	if _, err := parseEDID([]byte("short")); err == nil {
		t.Error("short EDID accepted")
	}
}

func TestConnectorName(t *testing.T) {
	for in, want := range map[string]string{"eDP-1": "internal", "HDMI-A-1": "HDMI", "DP-3": "DisplayPort", "DVI-D-1": "DVI", "VGA-1": "VGA", "Writeback-1": "Writeback-1"} {
		if got, _ := connectorName(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
